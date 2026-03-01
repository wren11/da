#include "pch.h"
#include "Bot/GameBot.h"
#include "Operations/WalkOperation.h"
#include "Operations/LoginOperation.h"
#include "Operations/PacketOperation.h"
#include "Operations/GameConstants.h"

namespace DarkAges {
    namespace Bot {

        // Static instance pointer for callback routing
        static GameBot* g_bot_instance = nullptr;

        static bool SendBufferWriteWrapper(void* buffer, const BYTE* data, DWORD size) {
            if (!buffer) return false;
            auto* rb = static_cast<Memory::RingBuffer*>(buffer);
            return rb->Write(data, size);
        }

        static bool RecvBufferWriteWrapper(void* buffer, const BYTE* data, DWORD size) {
            if (!buffer) return false;
            auto* rb = static_cast<Memory::RingBuffer*>(buffer);
            return rb->Write(data, size);
        }

        GameBot::GameBot() : running_(false), silent_mode_(false), serial_id_(0),
            active_flood_(false), active_walk_(false), active_hooks_(false) {
            config_ = std::make_unique<Config::Configuration>();
            bot_config_ = std::make_unique<Config::BotConfiguration>();
            g_bot_instance = this;
        }

        GameBot::~GameBot() {
            g_bot_instance = nullptr;
            Shutdown();
        }

        bool GameBot::Initialize() {
            DWORD pid = 0;
            if (!FindProcess(L"Durkages.exe", pid)) {
                std::cout << "[ERROR] Target process not found\n";
                return false;
            }
            try {
                process_ = std::make_unique<Memory::Process>(pid);
                process_->Attach();
                std::cout << "[SYSTEM] Attached to process. Base: 0x"
                    << std::hex << reinterpret_cast<DWORD>(process_->GetBaseAddress()) << std::dec << "\n";
                InitializeCallbacks();
                config_->Load();
                bot_config_->Load();
                InitializeBotSystems();
                ApplyBotConfig();
                running_.store(true);
                std::cout << "[SYSTEM] Bot initialized successfully\n";
                return true;
            }
            catch (const std::exception& e) {
                std::cout << "[ERROR] Initialization failed: " << e.what() << "\n";
                return false;
            }
        }

        void GameBot::InitializeBotSystems() {
            auto& mm = process_->GetMemoryManager();

            combat_manager_ = std::make_unique<CombatManager>(mm, player_state_, entity_tracker_, spellbook_);
            heal_manager_ = std::make_unique<HealManager>(mm, player_state_, spellbook_);
            buff_manager_ = std::make_unique<BuffManager>(mm, player_state_, spellbook_);
            loot_manager_ = std::make_unique<LootManager>(mm, player_state_, entity_tracker_);
            chat_handler_ = std::make_unique<ChatCommandHandler>();

            // Set up chat command context
            ChatCommandContext cmd_ctx;
            cmd_ctx.memory = &mm;
            cmd_ctx.combat = combat_manager_.get();
            cmd_ctx.heal = heal_manager_.get();
            cmd_ctx.buffs = buff_manager_.get();
            cmd_ctx.loot = loot_manager_.get();
            cmd_ctx.player = &player_state_;
            cmd_ctx.spellbook = &spellbook_;
            chat_handler_->SetContext(cmd_ctx);

            std::cout << "[SYSTEM] Bot systems initialized\n";
        }

        void GameBot::ApplyBotConfig() {
            const auto& settings = bot_config_->GetSettings();

            // Apply combat config
            CombatConfig cc;
            cc.enabled = settings.combat_enabled;
            cc.use_spells = settings.combat_use_spells;
            cc.use_skills = settings.combat_use_skills;
            cc.use_melee = settings.combat_use_melee;
            cc.engage_range = settings.combat_range;
            cc.attack_interval_ms = settings.combat_attack_interval;
            cc.spell_interval_ms = settings.combat_spell_interval;
            cc.skill_interval_ms = settings.combat_skill_interval;
            combat_manager_->SetConfig(cc);

            // Apply heal config
            HealConfig hc;
            hc.enabled = settings.heal_enabled;
            hc.heal_hp_threshold = settings.heal_threshold;
            hc.critical_hp_threshold = settings.heal_critical;
            hc.heal_interval_ms = settings.heal_interval;
            hc.use_items_when_no_mp = settings.heal_use_items;
            hc.heal_item_slot = settings.heal_item_slot;
            heal_manager_->SetConfig(hc);

            // Apply buff config
            BuffConfig bc;
            bc.enabled = settings.buff_enabled;
            bc.min_mp_percent = settings.buff_min_mp;
            bc.buff_interval_ms = settings.buff_interval;
            for (const auto& b : settings.buff_list) {
                bc.buffs.emplace_back(b.slot, b.name, b.duration_ms);
            }
            buff_manager_->SetConfig(bc);

            // Apply loot config
            LootConfig lc;
            lc.enabled = settings.loot_enabled;
            lc.pickup_range = settings.loot_range;
            lc.pickup_interval_ms = settings.loot_interval;
            loot_manager_->SetConfig(lc);

            // Apply chat commands config
            chat_handler_->SetEnabled(settings.chat_commands_enabled);
            chat_handler_->SetMaster(settings.master_name);

            // Load spells and skills
            for (const auto& s : settings.spells) {
                spellbook_.AddSpell(s);
            }
            for (const auto& s : settings.skills) {
                spellbook_.AddSkill(s);
            }

            std::cout << "[CONFIG] Bot configuration loaded from botconfig.conf\n";
        }

        void GameBot::Shutdown() {
            if (!running_.load()) return;
            running_.store(false);
            if (active_hooks_) process_->UninstallHooks();
            CleanupPacketCallbacks();
            if (process_) process_->Detach();
        }

        void GameBot::Update() {
            if (!running_.load()) return;
            ProcessInput();
            UpdateOperations();
            UpdateBotSystems();
            auto& mm = static_cast<Memory::MemoryManager&>(process_->GetMemoryManager());
            mm.CollectGarbage();
            Sleep(10);
        }

        void GameBot::UpdateBotSystems() {
            // Update bot managers (heal has highest priority)
            if (heal_manager_) heal_manager_->Update();
            if (buff_manager_) buff_manager_->Update();
            if (combat_manager_) combat_manager_->Update();
            if (loot_manager_) loot_manager_->Update();

            // Periodic entity purge
            auto now = std::chrono::steady_clock::now();
            auto purge_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                now - last_purge_time_).count();
            if (purge_elapsed > 10) {
                entity_tracker_.PurgeStale();
                last_purge_time_ = now;
            }
        }

        void GameBot::WhisperCallback(const std::string& sender, const std::string& message) {
            if (g_bot_instance && g_bot_instance->chat_handler_) {
                g_bot_instance->chat_handler_->OnWhisper(sender, message);
            }
        }

        bool GameBot::FindProcess(const std::wstring& process_name, DWORD& pid) {
            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == INVALID_HANDLE_VALUE) return false;
            PROCESSENTRY32W entry;
            entry.dwSize = sizeof(PROCESSENTRY32W);
            bool found = false;
            if (Process32FirstW(snapshot, &entry)) {
                do {
                    if (_wcsicmp(entry.szExeFile, process_name.c_str()) == 0) {
                        pid = entry.th32ProcessID;
                        found = true;
                        break;
                    }
                } while (Process32NextW(snapshot, &entry));
            }
            CloseHandle(snapshot);
            return found;
        }

        void GameBot::InitializeCallbacks() {
            PacketCallbackContext ctx = {};
            ctx.send_buffer = &process_->GetSendBuffer();
            ctx.recv_buffer = &process_->GetRecvBuffer();
            ctx.silent_mode = &silent_mode_;
            ctx.serial_id = &serial_id_;
            ctx.player_name = &player_name_;
            ctx.callback_lock = &callback_lock_;
            ctx.send_buffer_write = SendBufferWriteWrapper;
            ctx.recv_buffer_write = RecvBufferWriteWrapper;
            ctx.player_state = &player_state_;
            ctx.entity_tracker = &entity_tracker_;
            ctx.whisper_handler = WhisperCallback;
            InitializePacketCallbacks(ctx);
        }

        void GameBot::ProcessInput() {
            if (!_kbhit()) return;
            int key = _getch();
            switch (key) {
            case 'q': case 'Q': running_.store(false); break;
            case '1': case '2': case '3': case '4': case '5':
            case '6': case '7': case '8': case '9':
                ExecuteLogin(key - '1'); break;
            case 'm': case 'M': ExecuteLoginAll(); break;
            case 'h': case 'H': ToggleHooks(); break;
            case 'd': case 'D': SetSilentMode(!GetSilentMode());
                std::cout << "[SYS] Silent mode: " << (GetSilentMode() ? "ON" : "OFF") << "\n"; break;
            case 't': case 'T': ToggleFlood(); break;
            case 'w': case 'W': ToggleWalk(); break;
            case 'c': case 'C': ToggleCombat(); break;
            case 'e': case 'E': ToggleHeal(); break;
            case 'b': case 'B': ToggleBuffs(); break;
            case 'l': case 'L': ToggleLoot(); break;
            case 'r': case 'R': ToggleChatCommands(); break;
            case 's': case 'S': PrintStatus(); break;
            case 'p': case 'P': PrintMenu(); break;
            }
        }

        void GameBot::UpdateOperations() {
            auto now = std::chrono::steady_clock::now();
            if (active_flood_) {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_send_time_).count();
                if (elapsed > 1000) {
                    Operations::PacketOperation op(process_->GetMemoryManager(), { 0x38, 0x01, 0x00 });
                    op.Execute();
                    last_send_time_ = now;
                }
            }
            if (active_walk_) {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_walk_time_).count();
                if (elapsed > Operations::GameConstants::INTERVAL_WALK_MS) {
                    Operations::WalkOperation op(process_->GetMemoryManager(), 1);
                    op.Execute();
                    last_walk_time_ = now;
                }
            }
        }

        void GameBot::ExecuteLogin(size_t account_index) {
            const auto& accounts = config_->GetAccounts();
            if (account_index >= accounts.size()) {
                std::cout << "[ERROR] Invalid account index\n";
                return;
            }
            const auto& cred = accounts[account_index];
            player_name_ = cred.username;
            player_state_.SetPlayerName(cred.username);
            Operations::LoginOperation op(process_->GetMemoryManager(), cred.username, cred.password);
            if (op.Execute()) {
                std::cout << "[AUTH] Login sequence completed for: " << cred.username << "\n";
            }
        }

        void GameBot::ExecuteLoginAll() {
            const auto& accounts = config_->GetAccounts();
            for (const auto& cred : accounts) {
                Operations::LoginOperation op(process_->GetMemoryManager(), cred.username, cred.password);
                op.Execute();
                Sleep(1000);
            }
        }

        void GameBot::ToggleHooks() {
            active_hooks_ = !active_hooks_;
            if (active_hooks_) {
                InitializeCallbacks();
                process_->InstallHooks(SendPacketCallback, RecvPacketCallback);
            }
            else {
                process_->UninstallHooks();
            }
            std::cout << "[SYS] Hooks: " << (active_hooks_ ? "ENABLED" : "DISABLED") << "\n";
        }

        void GameBot::ToggleFlood() {
            active_flood_ = !active_flood_;
            std::cout << "[SYS] Flood: " << (active_flood_ ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleWalk() {
            active_walk_ = !active_walk_;
            std::cout << "[SYS] Walk: " << (active_walk_ ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleCombat() {
            if (!combat_manager_) return;
            combat_manager_->SetEnabled(!combat_manager_->IsEnabled());
            std::cout << "[SYS] Combat: " << (combat_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleHeal() {
            if (!heal_manager_) return;
            heal_manager_->SetEnabled(!heal_manager_->IsEnabled());
            std::cout << "[SYS] Heal: " << (heal_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleBuffs() {
            if (!buff_manager_) return;
            buff_manager_->SetEnabled(!buff_manager_->IsEnabled());
            std::cout << "[SYS] Buffs: " << (buff_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleLoot() {
            if (!loot_manager_) return;
            loot_manager_->SetEnabled(!loot_manager_->IsEnabled());
            std::cout << "[SYS] Loot: " << (loot_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
        }

        void GameBot::ToggleChatCommands() {
            if (!chat_handler_) return;
            chat_handler_->SetEnabled(!chat_handler_->IsEnabled());
            std::cout << "[SYS] Chat Commands: " << (chat_handler_->IsEnabled() ? "ON" : "OFF") << "\n";
        }

        void GameBot::PrintStatus() const {
            std::cout << "\n[ BOT STATUS ]\n";
            std::cout << "  Player: " << player_name_ << "\n";
            std::cout << "  HP: " << player_state_.GetHP() << "/" << player_state_.GetMaxHP()
                << " (" << std::fixed << std::setprecision(0) << player_state_.GetHPPercent() << "%)\n";
            std::cout << "  MP: " << player_state_.GetMP() << "/" << player_state_.GetMaxMP()
                << " (" << std::fixed << std::setprecision(0) << player_state_.GetMPPercent() << "%)\n";
            auto pos = player_state_.GetPosition();
            std::cout << "  Position: (" << pos.x << ", " << pos.y << ")\n";
            std::cout << "  Serial: 0x" << std::hex << player_state_.GetSerialId() << std::dec << "\n";
            std::cout << "  Entities tracked: " << entity_tracker_.Count() << "\n";
            std::cout << "  ---\n";
            std::cout << "  Hooks:    " << (active_hooks_ ? "ON" : "OFF") << "\n";
            std::cout << "  Combat:   " << (combat_manager_ && combat_manager_->IsEnabled() ? "ON" : "OFF");
            if (combat_manager_ && combat_manager_->IsEnabled()) {
                std::cout << " (Kills: " << combat_manager_->GetKills() << ")";
                if (combat_manager_->GetCurrentTarget()) {
                    std::cout << " [Target: 0x" << std::hex << combat_manager_->GetCurrentTarget() << std::dec << "]";
                }
            }
            std::cout << "\n";
            std::cout << "  Heal:     " << (heal_manager_ && heal_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
            std::cout << "  Buffs:    " << (buff_manager_ && buff_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
            std::cout << "  Loot:     " << (loot_manager_ && loot_manager_->IsEnabled() ? "ON" : "OFF") << "\n";
            std::cout << "  Chat Cmd: " << (chat_handler_ && chat_handler_->IsEnabled() ? "ON" : "OFF") << "\n";
            std::cout << "\n";
        }

        void GameBot::PrintMenu() const {
            std::cout << "\n[ OPERATIONS MENU ]\n";
            const auto& accounts = config_->GetAccounts();
            for (size_t i = 0; i < accounts.size() && i < 9; ++i) {
                std::cout << "  " << (i + 1) << " : Login [" << accounts[i].username << "]\n";
            }
            std::cout << "  M : Login All\n";
            std::cout << "  ---\n";
            std::cout << "  H : Toggle Hooks\n";
            std::cout << "  C : Toggle Auto Combat\n";
            std::cout << "  E : Toggle Auto Heal\n";
            std::cout << "  B : Toggle Auto Buffs\n";
            std::cout << "  L : Toggle Auto Loot\n";
            std::cout << "  W : Toggle Auto Walk\n";
            std::cout << "  R : Toggle Chat Commands\n";
            std::cout << "  ---\n";
            std::cout << "  T : Toggle Packet Flood\n";
            std::cout << "  D : Toggle Silent Mode\n";
            std::cout << "  S : Show Status\n";
            std::cout << "  P : Show Menu\n";
            std::cout << "  Q : Quit\n";
            std::cout << "\n> ";
        }
    }
}
