#pragma once
#include "pch.h"
#include "Core/IMemoryManager.h"
#include "Bot/CombatManager.h"
#include "Bot/HealManager.h"
#include "Bot/BuffManager.h"
#include "Bot/LootManager.h"
#include "State/PlayerState.h"
#include "State/SpellBook.h"

namespace DarkAges {
    namespace Bot {

        struct ChatCommandContext {
            Core::IMemoryManager* memory;
            CombatManager* combat;
            HealManager* heal;
            BuffManager* buffs;
            LootManager* loot;
            State::PlayerState* player;
            State::SpellBook* spellbook;
            std::string master_name;
        };

        class ChatCommandHandler {
        private:
            ChatCommandContext ctx_;
            bool enabled_;
            std::mutex lock_;

            struct CommandResult {
                bool handled;
                std::string response;
            };

            CommandResult HandleCommand(const std::string& sender, const std::string& message);
            CommandResult CmdStatus();
            CommandResult CmdCombat(const std::string& args);
            CommandResult CmdHeal(const std::string& args);
            CommandResult CmdBuff(const std::string& args);
            CommandResult CmdLoot(const std::string& args);
            CommandResult CmdSpell(const std::string& args);
            CommandResult CmdSkill(const std::string& args);
            CommandResult CmdFollow(const std::string& args);
            CommandResult CmdStop();
            CommandResult CmdHelp();

            std::pair<std::string, std::string> SplitCommand(const std::string& msg);
            bool IsMaster(const std::string& sender) const;

        public:
            ChatCommandHandler();

            void SetContext(const ChatCommandContext& ctx) { ctx_ = ctx; }
            void SetEnabled(bool enabled) { enabled_ = enabled; }
            bool IsEnabled() const { return enabled_; }
            void SetMaster(const std::string& name) { ctx_.master_name = name; }

            void OnWhisper(const std::string& sender, const std::string& message);
        };
    }
}
