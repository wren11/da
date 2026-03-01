#pragma once
#include "pch.h"
#include "Core/IMemoryManager.h"
#include "State/PlayerState.h"
#include "State/SpellBook.h"

namespace DarkAges {
    namespace Bot {

        struct HealConfig {
            bool enabled = false;
            float heal_hp_threshold = 70.0f;
            float critical_hp_threshold = 30.0f;
            uint8_t heal_spell_slot = 0;
            uint8_t group_heal_spell_slot = 0;
            uint32_t heal_interval_ms = 1000;
            uint32_t heal_item_slot = 0;
            bool use_items_when_no_mp = false;
        };

        class HealManager {
        private:
            Core::IMemoryManager& memory_;
            State::PlayerState& player_;
            State::SpellBook& spellbook_;
            HealConfig config_;
            std::chrono::steady_clock::time_point last_heal_;
            std::mutex lock_;

        public:
            HealManager(Core::IMemoryManager& memory, State::PlayerState& player,
                State::SpellBook& spellbook);

            void Update();
            void SetConfig(const HealConfig& config) { config_ = config; }
            HealConfig& GetConfig() { return config_; }
            void SetEnabled(bool enabled) { config_.enabled = enabled; }
            bool IsEnabled() const { return config_.enabled; }

        private:
            bool ShouldHeal() const;
            bool IsCritical() const;
            void CastHeal();
            void UseHealItem();
        };
    }
}
