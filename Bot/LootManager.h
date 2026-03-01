#pragma once
#include "pch.h"
#include "Core/IMemoryManager.h"
#include "State/PlayerState.h"
#include "State/EntityTracker.h"

namespace DarkAges {
    namespace Bot {

        struct LootConfig {
            bool enabled = false;
            double pickup_range = 2.0;
            uint32_t pickup_interval_ms = 500;
            uint32_t pickup_delay_after_kill_ms = 300;
        };

        class LootManager {
        private:
            Core::IMemoryManager& memory_;
            State::PlayerState& player_;
            State::EntityTracker& entities_;
            LootConfig config_;
            std::chrono::steady_clock::time_point last_pickup_;
            std::mutex lock_;

        public:
            LootManager(Core::IMemoryManager& memory, State::PlayerState& player,
                State::EntityTracker& entities);

            void Update();
            void SetConfig(const LootConfig& config) { config_ = config; }
            LootConfig& GetConfig() { return config_; }
            void SetEnabled(bool enabled) { config_.enabled = enabled; }
            bool IsEnabled() const { return config_.enabled; }
        };
    }
}
