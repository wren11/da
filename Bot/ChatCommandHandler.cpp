#include "pch.h"
#include "Bot/ChatCommandHandler.h"
#include "Operations/ChatOperation.h"
#include "Operations/FollowOperation.h"

namespace DarkAges {
    namespace Bot {

        ChatCommandHandler::ChatCommandHandler() : enabled_(false) {
            ctx_ = {};
        }

        bool ChatCommandHandler::IsMaster(const std::string& sender) const {
            if (ctx_.master_name.empty()) return true; // No master set = accept all
            return _stricmp(sender.c_str(), ctx_.master_name.c_str()) == 0;
        }

        std::pair<std::string, std::string> ChatCommandHandler::SplitCommand(const std::string& msg) {
            size_t space = msg.find(' ');
            if (space == std::string::npos) {
                return { msg, "" };
            }
            return { msg.substr(0, space), msg.substr(space + 1) };
        }

        void ChatCommandHandler::OnWhisper(const std::string& sender, const std::string& message) {
            if (!enabled_ || !ctx_.memory) return;
            if (!IsMaster(sender)) return;

            std::lock_guard<std::mutex> lock(lock_);
            printf("[CMD] %s: %s\n", sender.c_str(), message.c_str());

            auto result = HandleCommand(sender, message);
            if (result.handled && !result.response.empty()) {
                Operations::ChatOperation reply(*ctx_.memory, Operations::ChatType::Whisper,
                    result.response, sender);
                reply.Execute();
            }
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::HandleCommand(
            const std::string& sender, const std::string& message) {

            auto [cmd, args] = SplitCommand(message);

            // Convert command to lowercase
            std::string lcmd = cmd;
            std::transform(lcmd.begin(), lcmd.end(), lcmd.begin(), ::tolower);

            if (lcmd == "status" || lcmd == "stat") return CmdStatus();
            if (lcmd == "combat" || lcmd == "fight") return CmdCombat(args);
            if (lcmd == "heal") return CmdHeal(args);
            if (lcmd == "buff") return CmdBuff(args);
            if (lcmd == "loot") return CmdLoot(args);
            if (lcmd == "spell") return CmdSpell(args);
            if (lcmd == "skill") return CmdSkill(args);
            if (lcmd == "follow") return CmdFollow(args);
            if (lcmd == "stop" || lcmd == "halt") return CmdStop();
            if (lcmd == "help" || lcmd == "?") return CmdHelp();

            return { false, "" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdStatus() {
            if (!ctx_.player) return { true, "No player data" };

            char buf[256];
            snprintf(buf, sizeof(buf),
                "HP:%u/%u MP:%u/%u | Combat:%s Heal:%s Buff:%s Loot:%s | Kills:%u",
                ctx_.player->GetHP(), ctx_.player->GetMaxHP(),
                ctx_.player->GetMP(), ctx_.player->GetMaxMP(),
                ctx_.combat && ctx_.combat->IsEnabled() ? "ON" : "OFF",
                ctx_.heal && ctx_.heal->IsEnabled() ? "ON" : "OFF",
                ctx_.buffs && ctx_.buffs->IsEnabled() ? "ON" : "OFF",
                ctx_.loot && ctx_.loot->IsEnabled() ? "ON" : "OFF",
                ctx_.combat ? ctx_.combat->GetKills() : 0);

            return { true, std::string(buf) };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdCombat(const std::string& args) {
            if (!ctx_.combat) return { true, "Combat system unavailable" };

            if (args == "on" || args == "start") {
                ctx_.combat->SetEnabled(true);
                return { true, "Combat ON" };
            }
            if (args == "off" || args == "stop") {
                ctx_.combat->SetEnabled(false);
                return { true, "Combat OFF" };
            }
            return { true, "Usage: combat on|off" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdHeal(const std::string& args) {
            if (!ctx_.heal) return { true, "Heal system unavailable" };

            if (args == "on" || args == "start") {
                ctx_.heal->SetEnabled(true);
                return { true, "Healing ON" };
            }
            if (args == "off" || args == "stop") {
                ctx_.heal->SetEnabled(false);
                return { true, "Healing OFF" };
            }

            // heal threshold <percent>
            auto [subcmd, val] = SplitCommand(args);
            if (subcmd == "threshold" && !val.empty()) {
                float pct = static_cast<float>(std::atof(val.c_str()));
                if (pct > 0 && pct <= 100) {
                    ctx_.heal->GetConfig().heal_hp_threshold = pct;
                    char buf[64];
                    snprintf(buf, sizeof(buf), "Heal threshold: %.0f%%", pct);
                    return { true, std::string(buf) };
                }
            }
            return { true, "Usage: heal on|off|threshold <pct>" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdBuff(const std::string& args) {
            if (!ctx_.buffs) return { true, "Buff system unavailable" };

            if (args == "on" || args == "start") {
                ctx_.buffs->SetEnabled(true);
                return { true, "Buffs ON" };
            }
            if (args == "off" || args == "stop") {
                ctx_.buffs->SetEnabled(false);
                return { true, "Buffs OFF" };
            }

            // buff add <slot> <name> <duration_sec>
            auto [subcmd, rest] = SplitCommand(args);
            if (subcmd == "add" && !rest.empty()) {
                auto [slot_str, name_rest] = SplitCommand(rest);
                auto [name, dur_str] = SplitCommand(name_rest);
                uint8_t slot = static_cast<uint8_t>(std::atoi(slot_str.c_str()));
                uint32_t dur = dur_str.empty() ? 60000 : static_cast<uint32_t>(std::atoi(dur_str.c_str())) * 1000;
                if (slot > 0 && !name.empty()) {
                    ctx_.buffs->AddBuff(slot, name, dur);
                    return { true, "Buff added: " + name };
                }
            }
            if (subcmd == "clear") {
                ctx_.buffs->ClearBuffs();
                return { true, "Buffs cleared" };
            }
            return { true, "Usage: buff on|off|add <slot> <name> [dur_s]|clear" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdLoot(const std::string& args) {
            if (!ctx_.loot) return { true, "Loot system unavailable" };

            if (args == "on" || args == "start") {
                ctx_.loot->SetEnabled(true);
                return { true, "Loot ON" };
            }
            if (args == "off" || args == "stop") {
                ctx_.loot->SetEnabled(false);
                return { true, "Loot OFF" };
            }
            return { true, "Usage: loot on|off" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdSpell(const std::string& args) {
            if (!ctx_.spellbook) return { true, "Spellbook unavailable" };

            auto [subcmd, rest] = SplitCommand(args);
            if (subcmd == "add" && !rest.empty()) {
                // spell add <slot> <type> <target> <mp_cost> <cooldown_ms> <name>
                // type: atk/heal/buff/debuff/util
                // target: self/single/aoe/none
                auto parts = std::vector<std::string>();
                std::string token;
                std::istringstream stream(rest);
                while (stream >> token) parts.push_back(token);

                if (parts.size() >= 6) {
                    uint8_t slot = static_cast<uint8_t>(std::atoi(parts[0].c_str()));
                    State::SpellType type = State::SpellType::Attack;
                    if (parts[1] == "heal") type = State::SpellType::Heal;
                    else if (parts[1] == "buff") type = State::SpellType::Buff;
                    else if (parts[1] == "debuff") type = State::SpellType::Debuff;
                    else if (parts[1] == "util") type = State::SpellType::Utility;

                    State::TargetType tgt = State::TargetType::SingleTarget;
                    if (parts[2] == "self") tgt = State::TargetType::Self;
                    else if (parts[2] == "aoe") tgt = State::TargetType::AreaOfEffect;
                    else if (parts[2] == "none") tgt = State::TargetType::NoTarget;

                    uint32_t mp_cost = static_cast<uint32_t>(std::atoi(parts[3].c_str()));
                    uint32_t cd = static_cast<uint32_t>(std::atoi(parts[4].c_str()));
                    std::string name = parts[5];
                    for (size_t i = 6; i < parts.size(); ++i) name += " " + parts[i];

                    ctx_.spellbook->AddSpell(State::SpellEntry(slot, name, type, tgt, mp_cost, cd));
                    return { true, "Spell added: " + name };
                }
                return { true, "Usage: spell add <slot> <atk|heal|buff> <self|single|aoe> <mp> <cd_ms> <name>" };
            }
            if (subcmd == "list") {
                auto spells = ctx_.spellbook->GetAllSpells();
                if (spells.empty()) return { true, "No spells configured" };
                std::string list = "Spells: ";
                for (const auto& s : spells) {
                    list += "[" + std::to_string(s.slot) + "]" + s.name + " ";
                }
                return { true, list };
            }
            if (subcmd == "clear") {
                ctx_.spellbook->Clear();
                return { true, "Spellbook cleared" };
            }
            return { true, "Usage: spell add|list|clear" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdSkill(const std::string& args) {
            if (!ctx_.spellbook) return { true, "Spellbook unavailable" };

            auto [subcmd, rest] = SplitCommand(args);
            if (subcmd == "add" && !rest.empty()) {
                // skill add <slot> <atk|util> <cooldown_ms> <name>
                auto parts = std::vector<std::string>();
                std::string token;
                std::istringstream stream(rest);
                while (stream >> token) parts.push_back(token);

                if (parts.size() >= 4) {
                    uint8_t slot = static_cast<uint8_t>(std::atoi(parts[0].c_str()));
                    bool is_atk = (parts[1] == "atk");
                    uint32_t cd = static_cast<uint32_t>(std::atoi(parts[2].c_str()));
                    std::string name = parts[3];
                    for (size_t i = 4; i < parts.size(); ++i) name += " " + parts[i];

                    ctx_.spellbook->AddSkill(State::SkillEntry(slot, name, is_atk, cd));
                    return { true, "Skill added: " + name };
                }
                return { true, "Usage: skill add <slot> <atk|util> <cd_ms> <name>" };
            }
            if (subcmd == "list") {
                auto skills = ctx_.spellbook->GetAllSkills();
                if (skills.empty()) return { true, "No skills configured" };
                std::string list = "Skills: ";
                for (const auto& s : skills) {
                    list += "[" + std::to_string(s.slot) + "]" + s.name + " ";
                }
                return { true, list };
            }
            return { true, "Usage: skill add|list" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdFollow(const std::string& args) {
            return { true, "Follow: use 'F' key in main menu" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdStop() {
            if (ctx_.combat) ctx_.combat->SetEnabled(false);
            if (ctx_.heal) ctx_.heal->SetEnabled(false);
            if (ctx_.buffs) ctx_.buffs->SetEnabled(false);
            if (ctx_.loot) ctx_.loot->SetEnabled(false);
            return { true, "All systems stopped" };
        }

        ChatCommandHandler::CommandResult ChatCommandHandler::CmdHelp() {
            return { true, "Commands: status|combat|heal|buff|loot|spell|skill|follow|stop|help" };
        }
    }
}
