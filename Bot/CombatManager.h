#pragma once
#include "pch.h"
#include "Core/IMemoryManager.h"
#include "State/PlayerState.h"
#include "State/EntityTracker.h"
#include "State/SpellBook.h"

namespace DarkAges {
    namespace Bot {

        struct CombatConfig {
            bool enabled = false;
            bool use_spells = true;
            bool use_skills = true;
            bool use_melee = true;
            uint8_t attack_spell_slot = 0;
            uint8_t attack_skill_slot = 0;
            double engage_range = 12.0;
            uint32_t attack_interval_ms = 800;
            uint32_t spell_interval_ms = 1500;
            uint32_t skill_interval_ms = 1200;
            uint32_t target_switch_delay_ms = 2000;
        };

        class CombatManager {
        private:
            Core::IMemoryManager& memory_;
            State::PlayerState& player_;
            State::EntityTracker& entities_;
            State::SpellBook& spellbook_;
            CombatConfig config_;
            DWORD current_target_;
            std::chrono::steady_clock::time_point last_attack_;
            std::chrono::steady_clock::time_point last_spell_;
            std::chrono::steady_clock::time_point last_skill_;
            std::chrono::steady_clock::time_point last_target_switch_;
            uint32_t kills_;
            std::mutex lock_;

        public:
            CombatManager(Core::IMemoryManager& memory, State::PlayerState& player,
                State::EntityTracker& entities, State::SpellBook& spellbook);

            void Update();
            void SetConfig(const CombatConfig& config) { config_ = config; }
            CombatConfig& GetConfig() { return config_; }
            void SetEnabled(bool enabled) { config_.enabled = enabled; }
            bool IsEnabled() const { return config_.enabled; }
            DWORD GetCurrentTarget() const { return current_target_; }
            uint32_t GetKills() const { return kills_; }
            void ResetKills() { kills_ = 0; }

        private:
            bool SelectTarget();
            void DoMeleeAttack();
            void DoSpellAttack();
            void DoSkillAttack();
            uint8_t DirectionTo(const State::Position& from, const State::Position& to);
        };
    }
}
