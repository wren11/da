#pragma once
#include "pch.h"
#include "State/PlayerState.h"

namespace DarkAges {
    namespace State {

        enum class EntityType : uint8_t {
            Unknown = 0,
            Player = 1,
            Monster = 2,
            NPC = 3,
            Item = 4
        };

        struct Entity {
            DWORD serial_id = 0;
            std::string name;
            EntityType type = EntityType::Unknown;
            Position position;
            uint16_t sprite = 0;
            std::chrono::steady_clock::time_point last_seen;
            bool is_alive = true;

            double DistanceTo(const Position& other) const {
                int dx = static_cast<int>(position.x) - static_cast<int>(other.x);
                int dy = static_cast<int>(position.y) - static_cast<int>(other.y);
                return std::sqrt(static_cast<double>(dx * dx + dy * dy));
            }
        };

        class EntityTracker {
        private:
            std::map<DWORD, Entity> entities_;
            mutable std::mutex lock_;
            static constexpr int ENTITY_TIMEOUT_SEC = 30;

        public:
            void AddOrUpdate(DWORD serial, const Entity& entity) {
                std::lock_guard<std::mutex> lock(lock_);
                auto it = entities_.find(serial);
                if (it != entities_.end()) {
                    it->second.position = entity.position;
                    it->second.sprite = entity.sprite;
                    it->second.is_alive = entity.is_alive;
                    it->second.last_seen = std::chrono::steady_clock::now();
                    if (!entity.name.empty()) it->second.name = entity.name;
                    if (entity.type != EntityType::Unknown) it->second.type = entity.type;
                }
                else {
                    Entity e = entity;
                    e.serial_id = serial;
                    e.last_seen = std::chrono::steady_clock::now();
                    entities_[serial] = e;
                }
            }

            void UpdatePosition(DWORD serial, uint16_t x, uint16_t y) {
                std::lock_guard<std::mutex> lock(lock_);
                auto it = entities_.find(serial);
                if (it != entities_.end()) {
                    it->second.position.x = x;
                    it->second.position.y = y;
                    it->second.last_seen = std::chrono::steady_clock::now();
                }
            }

            void Remove(DWORD serial) {
                std::lock_guard<std::mutex> lock(lock_);
                entities_.erase(serial);
            }

            void MarkDead(DWORD serial) {
                std::lock_guard<std::mutex> lock(lock_);
                auto it = entities_.find(serial);
                if (it != entities_.end()) {
                    it->second.is_alive = false;
                }
            }

            Entity* GetEntity(DWORD serial) {
                std::lock_guard<std::mutex> lock(lock_);
                auto it = entities_.find(serial);
                if (it != entities_.end()) return &it->second;
                return nullptr;
            }

            Entity FindNearestMonster(const Position& from) const {
                std::lock_guard<std::mutex> lock(lock_);
                Entity nearest;
                double min_dist = 999999.0;
                for (const auto& [id, ent] : entities_) {
                    if (ent.type != EntityType::Monster || !ent.is_alive) continue;
                    double d = ent.DistanceTo(from);
                    if (d < min_dist) {
                        min_dist = d;
                        nearest = ent;
                    }
                }
                return nearest;
            }

            std::vector<Entity> GetMonstersInRange(const Position& from, double range) const {
                std::lock_guard<std::mutex> lock(lock_);
                std::vector<Entity> result;
                for (const auto& [id, ent] : entities_) {
                    if (ent.type != EntityType::Monster || !ent.is_alive) continue;
                    if (ent.DistanceTo(from) <= range) {
                        result.push_back(ent);
                    }
                }
                return result;
            }

            std::vector<Entity> GetPlayers() const {
                std::lock_guard<std::mutex> lock(lock_);
                std::vector<Entity> result;
                for (const auto& [id, ent] : entities_) {
                    if (ent.type == EntityType::Player) {
                        result.push_back(ent);
                    }
                }
                return result;
            }

            std::vector<Entity> GetGroundItems(const Position& from, double range) const {
                std::lock_guard<std::mutex> lock(lock_);
                std::vector<Entity> result;
                for (const auto& [id, ent] : entities_) {
                    if (ent.type == EntityType::Item && ent.DistanceTo(from) <= range) {
                        result.push_back(ent);
                    }
                }
                return result;
            }

            void PurgeStale() {
                std::lock_guard<std::mutex> lock(lock_);
                auto now = std::chrono::steady_clock::now();
                for (auto it = entities_.begin(); it != entities_.end(); ) {
                    auto age = std::chrono::duration_cast<std::chrono::seconds>(
                        now - it->second.last_seen).count();
                    if (age > ENTITY_TIMEOUT_SEC) {
                        it = entities_.erase(it);
                    }
                    else {
                        ++it;
                    }
                }
            }

            size_t Count() const {
                std::lock_guard<std::mutex> lock(lock_);
                return entities_.size();
            }

            void Clear() {
                std::lock_guard<std::mutex> lock(lock_);
                entities_.clear();
            }
        };
    }
}
