#include "pch.h"
#include "Bot/BuffManager.h"
#include "Operations/SpellCastOperation.h"

namespace DarkAges {
    namespace Bot {

        BuffManager::BuffManager(Core::IMemoryManager& memory, State::PlayerState& player,
            State::SpellBook& spellbook)
            : memory_(memory), player_(player), spellbook_(spellbook) {
        }

        void BuffManager::Update() {
            if (!config_.enabled || player_.IsDead()) return;
            std::lock_guard<std::mutex> lock(lock_);

            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - last_buff_check_).count();

            if (elapsed < config_.buff_interval_ms) return;
            last_buff_check_ = now;

            // Don't buff if MP is too low
            if (player_.GetMPPercent() < config_.min_mp_percent) return;

            for (auto& buff : config_.buffs) {
                if (!buff.NeedsRefresh()) continue;

                DWORD self_serial = player_.GetSerialId();
                Operations::SpellCastOperation op(memory_, buff.spell_slot, self_serial);
                if (op.Execute()) {
                    buff.last_applied = std::chrono::steady_clock::now();
                    printf("[BUFF] Applied %s (slot %u)\n", buff.name.c_str(), buff.spell_slot);
                    return; // Only one buff per tick
                }
            }
        }

        void BuffManager::AddBuff(uint8_t slot, const std::string& name, uint32_t duration_ms) {
            std::lock_guard<std::mutex> lock(lock_);
            for (auto& b : config_.buffs) {
                if (b.spell_slot == slot) {
                    b.name = name;
                    b.duration_ms = duration_ms;
                    return;
                }
            }
            config_.buffs.emplace_back(slot, name, duration_ms);
        }

        void BuffManager::RemoveBuff(uint8_t slot) {
            std::lock_guard<std::mutex> lock(lock_);
            config_.buffs.erase(
                std::remove_if(config_.buffs.begin(), config_.buffs.end(),
                    [slot](const BuffEntry& b) { return b.spell_slot == slot; }),
                config_.buffs.end());
        }

        void BuffManager::ClearBuffs() {
            std::lock_guard<std::mutex> lock(lock_);
            config_.buffs.clear();
        }
    }
}
