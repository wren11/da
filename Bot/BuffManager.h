#pragma once
#include "pch.h"
#include "Core/IMemoryManager.h"
#include "State/PlayerState.h"
#include "State/SpellBook.h"

namespace DarkAges {
    namespace Bot {

        struct BuffEntry {
            uint8_t spell_slot;
            std::string name;
            uint32_t duration_ms;
            std::chrono::steady_clock::time_point last_applied;

            BuffEntry() : spell_slot(0), duration_ms(60000) {}
            BuffEntry(uint8_t slot, const std::string& n, uint32_t dur)
                : spell_slot(slot), name(n), duration_ms(dur) {}

            bool NeedsRefresh() const {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - last_applied).count();
                // Refresh at 90% of duration to avoid gaps
                return elapsed >= static_cast<long long>(duration_ms * 0.9);
            }
        };

        struct BuffConfig {
            bool enabled = false;
            std::vector<BuffEntry> buffs;
            uint32_t buff_interval_ms = 2000;
            float min_mp_percent = 20.0f;
        };

        class BuffManager {
        private:
            Core::IMemoryManager& memory_;
            State::PlayerState& player_;
            State::SpellBook& spellbook_;
            BuffConfig config_;
            std::chrono::steady_clock::time_point last_buff_check_;
            std::mutex lock_;

        public:
            BuffManager(Core::IMemoryManager& memory, State::PlayerState& player,
                State::SpellBook& spellbook);

            void Update();
            void SetConfig(const BuffConfig& config) { config_ = config; }
            BuffConfig& GetConfig() { return config_; }
            void SetEnabled(bool enabled) { config_.enabled = enabled; }
            bool IsEnabled() const { return config_.enabled; }
            void AddBuff(uint8_t slot, const std::string& name, uint32_t duration_ms);
            void RemoveBuff(uint8_t slot);
            void ClearBuffs();
        };
    }
}
