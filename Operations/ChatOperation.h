#pragma once
#include "Operations/OperationBase.h"

namespace DarkAges {
    namespace Operations {

        enum class ChatType : uint8_t {
            Say = 0,
            Shout = 1,
            Whisper = 2
        };

        class ChatOperation : public OperationBase {
        private:
            ChatType type_;
            std::string message_;
            std::string target_name_;
        public:
            ChatOperation(Core::IMemoryManager& memory, ChatType type,
                const std::string& message, const std::string& target = "");
            bool Execute() override;
            std::string GetName() const override { return "Chat"; }
        };
    }
}
