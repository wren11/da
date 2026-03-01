#include "pch.h"
#include "Config/BotConfiguration.h"
#include <sstream>

namespace DarkAges {
    namespace Config {

        BotConfiguration::BotConfiguration(const std::string& config_file)
            : config_file_(config_file) {
        }

        bool BotConfiguration::Load() {
            std::ifstream file(config_file_);
            if (!file.is_open()) {
                Save(); // Create default config
                return false;
            }

            std::string line;
            while (std::getline(file, line)) {
                // Trim whitespace
                line.erase(0, line.find_first_not_of(" \t\r\n"));
                line.erase(line.find_last_not_of(" \t\r\n") + 1);
                if (line.empty() || line[0] == '#') continue;
                ParseLine(line);
            }
            return true;
        }

        void BotConfiguration::ParseLine(const std::string& line) {
            // Handle spell/skill/buff definitions
            if (line.substr(0, 6) == "spell:") {
                ParseSpellLine(line.substr(6));
                return;
            }
            if (line.substr(0, 6) == "skill:") {
                ParseSkillLine(line.substr(6));
                return;
            }
            if (line.substr(0, 5) == "buff:") {
                ParseBuffLine(line.substr(5));
                return;
            }

            // Key=value pairs
            size_t eq = line.find('=');
            if (eq == std::string::npos) return;

            std::string key = line.substr(0, eq);
            std::string val = line.substr(eq + 1);
            key.erase(0, key.find_first_not_of(" \t"));
            key.erase(key.find_last_not_of(" \t") + 1);
            val.erase(0, val.find_first_not_of(" \t"));
            val.erase(val.find_last_not_of(" \t") + 1);

            // Combat settings
            if (key == "combat_enabled") settings_.combat_enabled = (val == "true" || val == "1");
            else if (key == "combat_use_spells") settings_.combat_use_spells = (val == "true" || val == "1");
            else if (key == "combat_use_skills") settings_.combat_use_skills = (val == "true" || val == "1");
            else if (key == "combat_use_melee") settings_.combat_use_melee = (val == "true" || val == "1");
            else if (key == "combat_range") settings_.combat_range = std::atof(val.c_str());
            else if (key == "combat_attack_interval") settings_.combat_attack_interval = static_cast<uint32_t>(std::atoi(val.c_str()));
            else if (key == "combat_spell_interval") settings_.combat_spell_interval = static_cast<uint32_t>(std::atoi(val.c_str()));
            else if (key == "combat_skill_interval") settings_.combat_skill_interval = static_cast<uint32_t>(std::atoi(val.c_str()));

            // Heal settings
            else if (key == "heal_enabled") settings_.heal_enabled = (val == "true" || val == "1");
            else if (key == "heal_threshold") settings_.heal_threshold = static_cast<float>(std::atof(val.c_str()));
            else if (key == "heal_critical") settings_.heal_critical = static_cast<float>(std::atof(val.c_str()));
            else if (key == "heal_interval") settings_.heal_interval = static_cast<uint32_t>(std::atoi(val.c_str()));
            else if (key == "heal_use_items") settings_.heal_use_items = (val == "true" || val == "1");
            else if (key == "heal_item_slot") settings_.heal_item_slot = static_cast<uint8_t>(std::atoi(val.c_str()));

            // Buff settings
            else if (key == "buff_enabled") settings_.buff_enabled = (val == "true" || val == "1");
            else if (key == "buff_min_mp") settings_.buff_min_mp = static_cast<float>(std::atof(val.c_str()));
            else if (key == "buff_interval") settings_.buff_interval = static_cast<uint32_t>(std::atoi(val.c_str()));

            // Loot settings
            else if (key == "loot_enabled") settings_.loot_enabled = (val == "true" || val == "1");
            else if (key == "loot_range") settings_.loot_range = std::atof(val.c_str());
            else if (key == "loot_interval") settings_.loot_interval = static_cast<uint32_t>(std::atoi(val.c_str()));

            // Chat commands
            else if (key == "chat_commands") settings_.chat_commands_enabled = (val == "true" || val == "1");
            else if (key == "master") settings_.master_name = val;
        }

        void BotConfiguration::ParseSpellLine(const std::string& line) {
            // Format: slot,type,target,mp_cost,cooldown_ms,name
            // type: atk/heal/buff/debuff/util
            // target: self/single/aoe/none
            std::istringstream ss(line);
            std::string token;
            std::vector<std::string> parts;
            while (std::getline(ss, token, ',')) {
                token.erase(0, token.find_first_not_of(" \t"));
                token.erase(token.find_last_not_of(" \t") + 1);
                parts.push_back(token);
            }
            if (parts.size() < 6) return;

            State::SpellEntry spell;
            spell.slot = static_cast<uint8_t>(std::atoi(parts[0].c_str()));

            if (parts[1] == "atk") spell.type = State::SpellType::Attack;
            else if (parts[1] == "heal") spell.type = State::SpellType::Heal;
            else if (parts[1] == "buff") spell.type = State::SpellType::Buff;
            else if (parts[1] == "debuff") spell.type = State::SpellType::Debuff;
            else spell.type = State::SpellType::Utility;

            if (parts[2] == "self") spell.target = State::TargetType::Self;
            else if (parts[2] == "single") spell.target = State::TargetType::SingleTarget;
            else if (parts[2] == "aoe") spell.target = State::TargetType::AreaOfEffect;
            else spell.target = State::TargetType::NoTarget;

            spell.mp_cost = static_cast<uint32_t>(std::atoi(parts[3].c_str()));
            spell.cooldown_ms = static_cast<uint32_t>(std::atoi(parts[4].c_str()));
            spell.name = parts[5];

            settings_.spells.push_back(spell);
        }

        void BotConfiguration::ParseSkillLine(const std::string& line) {
            // Format: slot,atk|util,cooldown_ms,name
            std::istringstream ss(line);
            std::string token;
            std::vector<std::string> parts;
            while (std::getline(ss, token, ',')) {
                token.erase(0, token.find_first_not_of(" \t"));
                token.erase(token.find_last_not_of(" \t") + 1);
                parts.push_back(token);
            }
            if (parts.size() < 4) return;

            State::SkillEntry skill;
            skill.slot = static_cast<uint8_t>(std::atoi(parts[0].c_str()));
            skill.is_attack = (parts[1] == "atk");
            skill.cooldown_ms = static_cast<uint32_t>(std::atoi(parts[2].c_str()));
            skill.name = parts[3];

            settings_.skills.push_back(skill);
        }

        void BotConfiguration::ParseBuffLine(const std::string& line) {
            // Format: slot,duration_ms,name
            std::istringstream ss(line);
            std::string token;
            std::vector<std::string> parts;
            while (std::getline(ss, token, ',')) {
                token.erase(0, token.find_first_not_of(" \t"));
                token.erase(token.find_last_not_of(" \t") + 1);
                parts.push_back(token);
            }
            if (parts.size() < 3) return;

            BotSettings::BuffDef buff;
            buff.slot = static_cast<uint8_t>(std::atoi(parts[0].c_str()));
            buff.duration_ms = static_cast<uint32_t>(std::atoi(parts[1].c_str()));
            buff.name = parts[2];

            settings_.buff_list.push_back(buff);
        }

        bool BotConfiguration::Save() {
            std::ofstream file(config_file_);
            if (!file.is_open()) return false;

            file << "# Dark Ages Bot Configuration\n";
            file << "# ===========================\n\n";

            file << "# -- Combat Settings --\n";
            file << "combat_enabled=" << (settings_.combat_enabled ? "true" : "false") << "\n";
            file << "combat_use_spells=" << (settings_.combat_use_spells ? "true" : "false") << "\n";
            file << "combat_use_skills=" << (settings_.combat_use_skills ? "true" : "false") << "\n";
            file << "combat_use_melee=" << (settings_.combat_use_melee ? "true" : "false") << "\n";
            file << "combat_range=" << settings_.combat_range << "\n";
            file << "combat_attack_interval=" << settings_.combat_attack_interval << "\n";
            file << "combat_spell_interval=" << settings_.combat_spell_interval << "\n";
            file << "combat_skill_interval=" << settings_.combat_skill_interval << "\n\n";

            file << "# -- Heal Settings --\n";
            file << "heal_enabled=" << (settings_.heal_enabled ? "true" : "false") << "\n";
            file << "heal_threshold=" << settings_.heal_threshold << "\n";
            file << "heal_critical=" << settings_.heal_critical << "\n";
            file << "heal_interval=" << settings_.heal_interval << "\n";
            file << "heal_use_items=" << (settings_.heal_use_items ? "true" : "false") << "\n";
            file << "heal_item_slot=" << static_cast<int>(settings_.heal_item_slot) << "\n\n";

            file << "# -- Buff Settings --\n";
            file << "buff_enabled=" << (settings_.buff_enabled ? "true" : "false") << "\n";
            file << "buff_min_mp=" << settings_.buff_min_mp << "\n";
            file << "buff_interval=" << settings_.buff_interval << "\n\n";

            file << "# -- Loot Settings --\n";
            file << "loot_enabled=" << (settings_.loot_enabled ? "true" : "false") << "\n";
            file << "loot_range=" << settings_.loot_range << "\n";
            file << "loot_interval=" << settings_.loot_interval << "\n\n";

            file << "# -- Chat Command Settings --\n";
            file << "chat_commands=" << (settings_.chat_commands_enabled ? "true" : "false") << "\n";
            file << "master=" << settings_.master_name << "\n\n";

            file << "# -- Spell Definitions --\n";
            file << "# Format: spell:slot,type(atk|heal|buff|debuff|util),target(self|single|aoe|none),mp_cost,cooldown_ms,name\n";
            for (const auto& s : settings_.spells) {
                std::string type_str, tgt_str;
                switch (s.type) {
                case State::SpellType::Attack: type_str = "atk"; break;
                case State::SpellType::Heal: type_str = "heal"; break;
                case State::SpellType::Buff: type_str = "buff"; break;
                case State::SpellType::Debuff: type_str = "debuff"; break;
                default: type_str = "util"; break;
                }
                switch (s.target) {
                case State::TargetType::Self: tgt_str = "self"; break;
                case State::TargetType::SingleTarget: tgt_str = "single"; break;
                case State::TargetType::AreaOfEffect: tgt_str = "aoe"; break;
                default: tgt_str = "none"; break;
                }
                file << "spell:" << static_cast<int>(s.slot) << "," << type_str << "," << tgt_str
                    << "," << s.mp_cost << "," << s.cooldown_ms << "," << s.name << "\n";
            }
            file << "\n";

            file << "# -- Skill Definitions --\n";
            file << "# Format: skill:slot,atk|util,cooldown_ms,name\n";
            for (const auto& s : settings_.skills) {
                file << "skill:" << static_cast<int>(s.slot) << "," << (s.is_attack ? "atk" : "util")
                    << "," << s.cooldown_ms << "," << s.name << "\n";
            }
            file << "\n";

            file << "# -- Buff List --\n";
            file << "# Format: buff:slot,duration_ms,name\n";
            for (const auto& b : settings_.buff_list) {
                file << "buff:" << static_cast<int>(b.slot) << "," << b.duration_ms
                    << "," << b.name << "\n";
            }

            return true;
        }
    }
}
