#pragma once
#include "pch.h"

namespace DarkAges {
    namespace State {

        struct Position {
            uint16_t x = 0;
            uint16_t y = 0;
        };

        class PlayerState {
        private:
            std::atomic<uint32_t> hp_;
            std::atomic<uint32_t> max_hp_;
            std::atomic<uint32_t> mp_;
            std::atomic<uint32_t> max_mp_;
            std::atomic<uint16_t> level_;
            std::atomic<uint16_t> ab_level_;
            Position position_;
            std::atomic<DWORD> serial_id_;
            std::string player_name_;
            std::atomic<uint8_t> direction_;
            std::atomic<bool> is_dead_;
            std::mutex lock_;
            std::chrono::steady_clock::time_point last_update_;

        public:
            PlayerState() : hp_(0), max_hp_(0), mp_(0), max_mp_(0),
                level_(0), ab_level_(0), serial_id_(0), direction_(0), is_dead_(false) {
                last_update_ = std::chrono::steady_clock::now();
            }

            void UpdateStats(uint32_t hp, uint32_t max_hp, uint32_t mp, uint32_t max_mp) {
                hp_.store(hp);
                max_hp_.store(max_hp);
                mp_.store(mp);
                max_mp_.store(max_mp);
                is_dead_.store(hp == 0);
                last_update_ = std::chrono::steady_clock::now();
            }

            void UpdatePosition(uint16_t x, uint16_t y) {
                std::lock_guard<std::mutex> lock(lock_);
                position_.x = x;
                position_.y = y;
            }

            void UpdateLevel(uint16_t level, uint16_t ab_level) {
                level_.store(level);
                ab_level_.store(ab_level);
            }

            void SetSerialId(DWORD id) { serial_id_.store(id); }
            void SetPlayerName(const std::string& name) {
                std::lock_guard<std::mutex> lock(lock_);
                player_name_ = name;
            }
            void SetDirection(uint8_t dir) { direction_.store(dir); }

            uint32_t GetHP() const { return hp_.load(); }
            uint32_t GetMaxHP() const { return max_hp_.load(); }
            uint32_t GetMP() const { return mp_.load(); }
            uint32_t GetMaxMP() const { return max_mp_.load(); }
            uint16_t GetLevel() const { return level_.load(); }
            uint16_t GetAbLevel() const { return ab_level_.load(); }
            DWORD GetSerialId() const { return serial_id_.load(); }
            uint8_t GetDirection() const { return direction_.load(); }
            bool IsDead() const { return is_dead_.load(); }

            Position GetPosition() const {
                // Not locked - reads of 16-bit values are atomic on x86
                return position_;
            }

            std::string GetPlayerName() const {
                std::lock_guard<std::mutex> lock(const_cast<std::mutex&>(lock_));
                return player_name_;
            }

            float GetHPPercent() const {
                uint32_t max = max_hp_.load();
                if (max == 0) return 100.0f;
                return (static_cast<float>(hp_.load()) / max) * 100.0f;
            }

            float GetMPPercent() const {
                uint32_t max = max_mp_.load();
                if (max == 0) return 100.0f;
                return (static_cast<float>(mp_.load()) / max) * 100.0f;
            }
        };
    }
}
