#include "pch.h"
#include "Operations/ChatOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        ChatOperation::ChatOperation(Core::IMemoryManager& memory, ChatType type,
            const std::string& message, const std::string& target)
            : OperationBase(memory), type_(type), message_(message), target_name_(target) {
        }

        bool ChatOperation::Execute() {
            std::vector<BYTE> payload;

            switch (type_) {
            case ChatType::Say: {
                // Say packet: opcode 0x0E
                // Format: [0x0E][0x00][msg_len (1 byte)][message]
                payload.push_back(0x0E);
                payload.push_back(0x00);
                payload.push_back(static_cast<BYTE>(message_.size()));
                payload.insert(payload.end(), message_.begin(), message_.end());
                break;
            }
            case ChatType::Shout: {
                // Shout packet: opcode 0x0E
                // Format: [0x0E][0x01][msg_len (1 byte)][message]
                payload.push_back(0x0E);
                payload.push_back(0x01);
                payload.push_back(static_cast<BYTE>(message_.size()));
                payload.insert(payload.end(), message_.begin(), message_.end());
                break;
            }
            case ChatType::Whisper: {
                // Whisper packet: opcode 0x19
                // Format: [0x19][name_len (1 byte)][target_name][msg_len (1 byte)][message]
                if (target_name_.empty()) return false;
                payload.push_back(0x19);
                payload.push_back(static_cast<BYTE>(target_name_.size()));
                payload.insert(payload.end(), target_name_.begin(), target_name_.end());
                payload.push_back(static_cast<BYTE>(message_.size()));
                payload.insert(payload.end(), message_.begin(), message_.end());
                break;
            }
            }

            if (payload.empty()) return false;
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
