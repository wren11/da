#include "pch.h"
#include "Bot/CombatManager.h"
#include "Operations/AttackOperation.h"
#include "Operations/SpellCastOperation.h"
#include "Operations/UseSkillOperation.h"
#include "Operations/WalkOperation.h"

namespace DarkAges {
    namespace Bot {

        CombatManager::CombatManager(Core::IMemoryManager& memory, State::PlayerState& player,
            State::EntityTracker& entities, State::SpellBook& spellbook)
            : memory_(memory), player_(player), entities_(entities), spellbook_(spellbook),
            current_target_(0), kills_(0) {
        }

        void CombatManager::Update() {
            if (!config_.enabled || player_.IsDead()) return;
            std::lock_guard<std::mutex> lock(lock_);

            if (!SelectTarget()) return;

            auto now = std::chrono::steady_clock::now();

            // Priority: Spells > Skills > Melee
            if (config_.use_spells) {
                auto spell_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now - last_spell_).count();
                if (spell_elapsed >= config_.spell_interval_ms) {
                    DoSpellAttack();
                    return;
                }
            }

            if (config_.use_skills) {
                auto skill_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now - last_skill_).count();
                if (skill_elapsed >= config_.skill_interval_ms) {
                    DoSkillAttack();
                    return;
                }
            }

            if (config_.use_melee) {
                auto atk_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now - last_attack_).count();
                if (atk_elapsed >= config_.attack_interval_ms) {
                    DoMeleeAttack();
                }
            }
        }

        bool CombatManager::SelectTarget() {
            // Check if current target is still valid
            if (current_target_ != 0) {
                auto* ent = entities_.GetEntity(current_target_);
                if (ent && ent->is_alive && ent->type == State::EntityType::Monster) {
                    double dist = ent->DistanceTo(player_.GetPosition());
                    if (dist <= config_.engage_range) return true;
                }
                current_target_ = 0;
            }

            // Rate-limit target switching
            auto now = std::chrono::steady_clock::now();
            auto switch_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - last_target_switch_).count();
            if (switch_elapsed < config_.target_switch_delay_ms && current_target_ == 0) {
                // Only delay if we just lost a target (killed it)
            }

            // Find nearest monster
            auto nearest = entities_.FindNearestMonster(player_.GetPosition());
            if (nearest.serial_id == 0) return false;

            double dist = nearest.DistanceTo(player_.GetPosition());
            if (dist > config_.engage_range) return false;

            current_target_ = nearest.serial_id;
            last_target_switch_ = now;
            printf("[COMBAT] Target acquired: %s [0x%08X] dist=%.1f\n",
                nearest.name.c_str(), nearest.serial_id, dist);
            return true;
        }

        void CombatManager::DoMeleeAttack() {
            auto* ent = entities_.GetEntity(current_target_);
            if (!ent) return;

            uint8_t dir = DirectionTo(player_.GetPosition(), ent->position);
            Operations::AttackOperation op(memory_, dir);
            if (op.Execute()) {
                last_attack_ = std::chrono::steady_clock::now();
            }
        }

        void CombatManager::DoSpellAttack() {
            auto* spell = spellbook_.FindReadyAttackSpell(player_.GetMP());
            if (!spell) return;

            Operations::SpellCastOperation op(memory_, spell->slot, current_target_);
            if (op.Execute()) {
                spell->MarkUsed();
                last_spell_ = std::chrono::steady_clock::now();
                printf("[COMBAT] Cast spell: %s -> [0x%08X]\n", spell->name.c_str(), current_target_);
            }
        }

        void CombatManager::DoSkillAttack() {
            auto* skill = spellbook_.FindReadyAttackSkill();
            if (!skill) return;

            Operations::UseSkillOperation op(memory_, skill->slot);
            if (op.Execute()) {
                skill->MarkUsed();
                last_skill_ = std::chrono::steady_clock::now();
            }
        }

        uint8_t CombatManager::DirectionTo(const State::Position& from, const State::Position& to) {
            int dx = static_cast<int>(to.x) - static_cast<int>(from.x);
            int dy = static_cast<int>(to.y) - static_cast<int>(from.y);

            if (std::abs(dy) >= std::abs(dx)) {
                return (dy < 0) ? 0 : 2;  // North : South
            }
            return (dx > 0) ? 1 : 3;  // East : West
        }
    }
}
