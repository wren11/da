#pragma once
#include "pch.h"
#include "Core/IGameBot.h"
#include "Memory/Process.h"
#include "Config/Configuration.h"
#include "Config/BotConfiguration.h"
#include "Operations/IOperation.h"
#include "Callbacks/PacketCallbacks.h"
#include "State/PlayerState.h"
#include "State/EntityTracker.h"
#include "State/SpellBook.h"
#include "Bot/CombatManager.h"
#include "Bot/HealManager.h"
#include "Bot/BuffManager.h"
#include "Bot/LootManager.h"
#include "Bot/ChatCommandHandler.h"

namespace DarkAges {
    namespace Bot {

        class GameBot : public Core::IGameBot {
        private:
            // Core systems
            std::unique_ptr<Memory::Process> process_;
            std::unique_ptr<Config::Configuration> config_;
            std::unique_ptr<Config::BotConfiguration> bot_config_;
            std::atomic<bool> running_;
            std::atomic<bool> silent_mode_;
            std::atomic<DWORD> serial_id_;
            std::string player_name_;
            std::mutex callback_lock_;
            std::chrono::steady_clock::time_point last_walk_time_;
            std::chrono::steady_clock::time_point last_send_time_;
            std::chrono::steady_clock::time_point last_purge_time_;
            bool active_flood_;
            bool active_walk_;
            bool active_hooks_;

            // Bot state
            State::PlayerState player_state_;
            State::EntityTracker entity_tracker_;
            State::SpellBook spellbook_;

            // Bot managers
            std::unique_ptr<CombatManager> combat_manager_;
            std::unique_ptr<HealManager> heal_manager_;
            std::unique_ptr<BuffManager> buff_manager_;
            std::unique_ptr<LootManager> loot_manager_;
            std::unique_ptr<ChatCommandHandler> chat_handler_;

            bool FindProcess(const std::wstring& process_name, DWORD& pid);
            void InitializeCallbacks();
            void InitializeBotSystems();
            void ApplyBotConfig();
            void ProcessInput();
            void UpdateOperations();
            void UpdateBotSystems();
            void PrintStatus() const;

            static void WhisperCallback(const std::string& sender, const std::string& message);

        public:
            GameBot();
            ~GameBot() override;
            bool Initialize() override;
            void Shutdown() override;
            void Update() override;
            bool IsRunning() const override { return running_.load(); }
            Core::IProcess& GetProcess() override { return *process_; }
            void SetSilentMode(bool enabled) { silent_mode_.store(enabled); }
            bool GetSilentMode() const { return silent_mode_.load(); }
            void ExecuteLogin(size_t account_index);
            void ExecuteLoginAll();
            void ToggleHooks();
            void ToggleFlood();
            void ToggleWalk();
            void ToggleCombat();
            void ToggleHeal();
            void ToggleBuffs();
            void ToggleLoot();
            void ToggleChatCommands();
            void PrintMenu() const;
        };
    }
}
