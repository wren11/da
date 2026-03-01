#pragma once
#include "pch.h"

namespace DarkAges {
    namespace State {

        enum class SpellType : uint8_t {
            Attack = 0,
            Heal = 1,
            Buff = 2,
            Debuff = 3,
            Utility = 4
        };

        enum class TargetType : uint8_t {
            Self = 0,
            SingleTarget = 1,
            AreaOfEffect = 2,
            NoTarget = 3
        };

        struct SpellEntry {
            uint8_t slot;
            std::string name;
            SpellType type;
            TargetType target;
            uint32_t mp_cost;
            uint32_t cooldown_ms;
            uint8_t min_lines;
            std::chrono::steady_clock::time_point last_cast;

            SpellEntry() : slot(0), type(SpellType::Utility), target(TargetType::NoTarget),
                mp_cost(0), cooldown_ms(1000), min_lines(0) {}

            SpellEntry(uint8_t s, const std::string& n, SpellType t, TargetType tgt,
                uint32_t mp, uint32_t cd, uint8_t lines = 0)
                : slot(s), name(n), type(t), target(tgt), mp_cost(mp),
                cooldown_ms(cd), min_lines(lines) {}

            bool IsReady() const {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - last_cast).count();
                return elapsed >= static_cast<long long>(cooldown_ms);
            }

            void MarkUsed() {
                last_cast = std::chrono::steady_clock::now();
            }
        };

        struct SkillEntry {
            uint8_t slot;
            std::string name;
            bool is_attack;
            uint32_t cooldown_ms;
            std::chrono::steady_clock::time_point last_use;

            SkillEntry() : slot(0), is_attack(false), cooldown_ms(1000) {}

            SkillEntry(uint8_t s, const std::string& n, bool atk, uint32_t cd)
                : slot(s), name(n), is_attack(atk), cooldown_ms(cd) {}

            bool IsReady() const {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - last_use).count();
                return elapsed >= static_cast<long long>(cooldown_ms);
            }

            void MarkUsed() {
                last_use = std::chrono::steady_clock::now();
            }
        };

        class SpellBook {
        private:
            std::vector<SpellEntry> spells_;
            std::vector<SkillEntry> skills_;
            mutable std::mutex lock_;

        public:
            void AddSpell(const SpellEntry& spell) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : spells_) {
                    if (s.slot == spell.slot) { s = spell; return; }
                }
                spells_.push_back(spell);
            }

            void AddSkill(const SkillEntry& skill) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : skills_) {
                    if (s.slot == skill.slot) { s = skill; return; }
                }
                skills_.push_back(skill);
            }

            SpellEntry* GetSpellBySlot(uint8_t slot) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : spells_) {
                    if (s.slot == slot) return &s;
                }
                return nullptr;
            }

            SpellEntry* GetSpellByName(const std::string& name) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : spells_) {
                    if (_stricmp(s.name.c_str(), name.c_str()) == 0) return &s;
                }
                return nullptr;
            }

            SkillEntry* GetSkillBySlot(uint8_t slot) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : skills_) {
                    if (s.slot == slot) return &s;
                }
                return nullptr;
            }

            SpellEntry* FindReadyHeal(uint32_t available_mp) {
                std::lock_guard<std::mutex> lock(lock_);
                SpellEntry* best = nullptr;
                for (auto& s : spells_) {
                    if (s.type == SpellType::Heal && s.IsReady() && s.mp_cost <= available_mp) {
                        if (!best || s.mp_cost > best->mp_cost) {
                            best = &s;
                        }
                    }
                }
                return best;
            }

            SpellEntry* FindReadyAttackSpell(uint32_t available_mp) {
                std::lock_guard<std::mutex> lock(lock_);
                SpellEntry* best = nullptr;
                for (auto& s : spells_) {
                    if (s.type == SpellType::Attack && s.IsReady() && s.mp_cost <= available_mp) {
                        if (!best || s.mp_cost > best->mp_cost) {
                            best = &s;
                        }
                    }
                }
                return best;
            }

            SpellEntry* FindReadyBuff(uint32_t available_mp) {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : spells_) {
                    if (s.type == SpellType::Buff && s.IsReady() && s.mp_cost <= available_mp) {
                        return &s;
                    }
                }
                return nullptr;
            }

            SkillEntry* FindReadyAttackSkill() {
                std::lock_guard<std::mutex> lock(lock_);
                for (auto& s : skills_) {
                    if (s.is_attack && s.IsReady()) return &s;
                }
                return nullptr;
            }

            std::vector<SpellEntry> GetSpellsByType(SpellType type) const {
                std::lock_guard<std::mutex> lock(lock_);
                std::vector<SpellEntry> result;
                for (const auto& s : spells_) {
                    if (s.type == type) result.push_back(s);
                }
                return result;
            }

            std::vector<SpellEntry> GetAllSpells() const {
                std::lock_guard<std::mutex> lock(lock_);
                return spells_;
            }

            std::vector<SkillEntry> GetAllSkills() const {
                std::lock_guard<std::mutex> lock(lock_);
                return skills_;
            }

            void Clear() {
                std::lock_guard<std::mutex> lock(lock_);
                spells_.clear();
                skills_.clear();
            }
        };
    }
}
