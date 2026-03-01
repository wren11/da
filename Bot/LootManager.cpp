#include "pch.h"
#include "Bot/LootManager.h"
#include "Operations/PickupItemOperation.h"

namespace DarkAges {
    namespace Bot {

        LootManager::LootManager(Core::IMemoryManager& memory, State::PlayerState& player,
            State::EntityTracker& entities)
            : memory_(memory), player_(player), entities_(entities) {
        }

        void LootManager::Update() {
            if (!config_.enabled || player_.IsDead()) return;
            std::lock_guard<std::mutex> lock(lock_);

            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - last_pickup_).count();

            if (elapsed < config_.pickup_interval_ms) return;

            auto items = entities_.GetGroundItems(player_.GetPosition(), config_.pickup_range);
            if (items.empty()) return;

            // Pick up closest item
            Operations::PickupItemOperation op(memory_, 0);
            if (op.Execute()) {
                last_pickup_ = now;
                printf("[LOOT] Picking up item\n");
            }
        }
    }
}
