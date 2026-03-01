#include "pch.h"
#include "Bot/HealManager.h"
#include "Operations/SpellCastOperation.h"
#include "Operations/UseItemOperation.h"

namespace DarkAges {
    namespace Bot {

        HealManager::HealManager(Core::IMemoryManager& memory, State::PlayerState& player,
            State::SpellBook& spellbook)
            : memory_(memory), player_(player), spellbook_(spellbook) {
        }

        void HealManager::Update() {
            if (!config_.enabled || player_.IsDead()) return;
            std::lock_guard<std::mutex> lock(lock_);

            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - last_heal_).count();

            if (elapsed < config_.heal_interval_ms) return;

            if (ShouldHeal()) {
                CastHeal();
            }
        }

        bool HealManager::ShouldHeal() const {
            return player_.GetHPPercent() <= config_.heal_hp_threshold;
        }

        bool HealManager::IsCritical() const {
            return player_.GetHPPercent() <= config_.critical_hp_threshold;
        }

        void HealManager::CastHeal() {
            // Try spell healing first
            auto* heal = spellbook_.FindReadyHeal(player_.GetMP());
            if (heal) {
                DWORD self_serial = player_.GetSerialId();
                Operations::SpellCastOperation op(memory_, heal->slot, self_serial);
                if (op.Execute()) {
                    heal->MarkUsed();
                    last_heal_ = std::chrono::steady_clock::now();
                    printf("[HEAL] Cast %s (HP: %.0f%%)\n", heal->name.c_str(), player_.GetHPPercent());
                    return;
                }
            }

            // Fall back to heal items if configured
            if (config_.use_items_when_no_mp && config_.heal_item_slot > 0) {
                UseHealItem();
            }
        }

        void HealManager::UseHealItem() {
            Operations::UseItemOperation op(memory_, static_cast<uint8_t>(config_.heal_item_slot));
            if (op.Execute()) {
                last_heal_ = std::chrono::steady_clock::now();
                printf("[HEAL] Used heal item slot %u (HP: %.0f%%)\n",
                    config_.heal_item_slot, player_.GetHPPercent());
            }
        }
    }
}
