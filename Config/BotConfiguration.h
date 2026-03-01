#pragma once
#include "pch.h"
#include "State/SpellBook.h"

namespace DarkAges {
    namespace Config {

        struct BotSettings {
            // Combat
            bool combat_enabled = false;
            bool combat_use_spells = true;
            bool combat_use_skills = true;
            bool combat_use_melee = true;
            double combat_range = 12.0;
            uint32_t combat_attack_interval = 800;
            uint32_t combat_spell_interval = 1500;
            uint32_t combat_skill_interval = 1200;

            // Healing
            bool heal_enabled = false;
            float heal_threshold = 70.0f;
            float heal_critical = 30.0f;
            uint32_t heal_interval = 1000;
            bool heal_use_items = false;
            uint8_t heal_item_slot = 0;

            // Buffs
            bool buff_enabled = false;
            float buff_min_mp = 20.0f;
            uint32_t buff_interval = 2000;

            // Loot
            bool loot_enabled = false;
            double loot_range = 2.0;
            uint32_t loot_interval = 500;

            // Chat commands
            bool chat_commands_enabled = false;
            std::string master_name;

            // Spells and skills (loaded from config)
            std::vector<State::SpellEntry> spells;
            std::vector<State::SkillEntry> skills;

            // Buff list
            struct BuffDef {
                uint8_t slot;
                std::string name;
                uint32_t duration_ms;
            };
            std::vector<BuffDef> buff_list;
        };

        class BotConfiguration {
        private:
            BotSettings settings_;
            std::string config_file_;

            void ParseLine(const std::string& line);
            void ParseSpellLine(const std::string& line);
            void ParseSkillLine(const std::string& line);
            void ParseBuffLine(const std::string& line);

        public:
            explicit BotConfiguration(const std::string& config_file = "botconfig.conf");
            bool Load();
            bool Save();
            const BotSettings& GetSettings() const { return settings_; }
            BotSettings& GetSettings() { return settings_; }
        };
    }
}
