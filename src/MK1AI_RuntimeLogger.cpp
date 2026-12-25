#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwchar>

namespace
{
    using GetPatternFn = uintptr_t(__cdecl*)(const char*, int);
    using CreateHookFn = int(__cdecl*)(void*, void*, void**);
    using GetVersionFn = const char* (__cdecl*)();
    using ImGuiTextFn = void(__cdecl*)(const char*);

    using GetScriptFn = void* (__fastcall*)(const char*, int, int);
    using GetFunctionIdFn = int(__fastcall*)(void*, unsigned int);
    using GetVariableFn = int64_t(__fastcall*)(void*, unsigned int);
    using CreateCharacterActionFn = void(__fastcall*)(void*, void*, unsigned int);
    // Exact target signature follows MKCharacter::ExecuteScript's call site in MKCharacter.cpp:
    // this, MKScriptCharacterAction*, int, int64.
    using ExecuteCharacterActionFn = void(__fastcall*)(void*, void*, int, int64_t);

    GetPatternFn g_getPattern = nullptr;
    CreateHookFn g_createHook = nullptr;
    GetVersionFn g_getVersion = nullptr;
    ImGuiTextFn g_imguiText = nullptr;

    GetScriptFn g_originalGetScript = nullptr;
    GetFunctionIdFn g_originalGetFunctionId = nullptr;
    GetVariableFn g_originalGetVariable = nullptr;
    CreateCharacterActionFn g_originalCreateAction = nullptr;
    ExecuteCharacterActionFn g_originalExecuteAction = nullptr;

    constexpr size_t kQueueCapacity = 8192;
    constexpr size_t kLineCapacity = 640;
    constexpr size_t kFlushBatch = 256;
    constexpr size_t kScriptSlots = 2048;
    constexpr size_t kLookupSlots = 4096;
    constexpr size_t kActionSlots = 2048;
    constexpr size_t kVariableSlots = 4096;

    struct LogEntry { char text[kLineCapacity]; };
    struct ScriptRecord
    {
        uintptr_t script = 0;
        char name[128]{};
        bool used = false;
    };
    struct LookupRecord
    {
        uintptr_t script = 0;
        unsigned int hash = 0;
        bool used = false;
    };
    struct ActionRecord
    {
        uintptr_t action = 0;
        uintptr_t script = 0;
        unsigned int functionIndex = 0;
        bool used = false;
    };
    struct VariableRecord
    {
        uintptr_t script = 0;
        unsigned int hash = 0;
        uint64_t lastEmittedValue = 0;
        ULONGLONG lastEmitTick = 0;
        bool used = false;
    };

    LogEntry g_queue[kQueueCapacity]{};
    ScriptRecord g_scripts[kScriptSlots]{};
    LookupRecord g_functionLookups[kLookupSlots]{};
    ActionRecord g_actions[kActionSlots]{};
    VariableRecord g_variables[kVariableSlots]{};

    size_t g_queueHead = 0;
    size_t g_queueTail = 0;
    size_t g_queueCount = 0;
    CRITICAL_SECTION g_lock{};
    bool g_lockInitialized = false;

    FILE* g_logFile = nullptr;
    volatile LONG g_active = 0;
    volatile LONG g_droppedEvents = 0;
    volatile LONG g_scriptEvents = 0;
    volatile LONG g_functionEvents = 0;
    volatile LONG g_variableEvents = 0;
    volatile LONG g_actionBuildEvents = 0;
    volatile LONG g_actionExecuteEvents = 0;
    int g_installedHooks = 0;
    char g_hostVersion[64] = "unknown";

    // Signatures copied from the supplied MK1Hook 0.5.9 PatternSolver.cpp.
    constexpr const char* kGetScriptPattern =
        "40 53 55 41 56 48 83 EC 30 41 0F B6 D8 4C 8B C1 0F B6 EA 48 85 C9 74 3E B9 ? ? ? ? 48 C7 C0";
    constexpr const char* kGetFunctionIdPattern =
        "48 89 5C 24 ? 48 89 7C 24 ? 8B 81 ? ? ? ? 33 FF 4C 8B D1 4C 63 DA 3B 81 ? ? ? ? 74 57 48 63 81";
    constexpr const char* kGetVariablePattern =
        "4C 8B C2 4C 8B C9 48 85 D2 0F 84 ? ? ? ? BA ? ? ? ? 48 C7 C0 ? ? ? ? 0F 1F 44 00";
    constexpr const char* kCreateCharacterActionPattern =
        "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 41 8B D8 48 8B FA 48 8B F1 E8 ? ? ? ? 48 8D 05 ? ? ? ? 89 9E ? ? ? ? 8B D3 48 89 06 48 8B CF C6 86";
    constexpr const char* kExecuteCharacterActionPattern =
        "48 8B C4 55 41 54 41 56 41 57 48 81 EC ? ? ? ? 48 89 58 D8 48 8B D9 48 89 70 D0 48 81 C1 ? ? ? ? 48 89 78 C8";

    void QueueEvent(const char* format, ...)
    {
        if (!g_lockInitialized || InterlockedCompareExchange(&g_active, 0, 0) == 0)
            return;

        char line[kLineCapacity]{};
        const int prefix = sprintf_s(line, "[%llu ms] [tid=%lu] ",
            static_cast<unsigned long long>(GetTickCount64()), GetCurrentThreadId());
        if (prefix < 0 || static_cast<size_t>(prefix) >= sizeof(line))
            return;

        va_list args;
        va_start(args, format);
        _vsnprintf_s(line + prefix, sizeof(line) - static_cast<size_t>(prefix), _TRUNCATE, format, args);
        va_end(args);

        EnterCriticalSection(&g_lock);
        if (g_queueCount < kQueueCapacity)
        {
            strcpy_s(g_queue[g_queueTail].text, line);
            g_queueTail = (g_queueTail + 1) % kQueueCapacity;
            ++g_queueCount;
        }
        else
        {
            InterlockedIncrement(&g_droppedEvents);
        }
        LeaveCriticalSection(&g_lock);
    }

    void FlushQueue(bool drainAll)
    {
        if (!g_logFile || !g_lockInitialized)
            return;

        do
        {
            char batch[kFlushBatch][kLineCapacity]{};
            size_t copied = 0;
            EnterCriticalSection(&g_lock);
            while (g_queueCount > 0 && copied < kFlushBatch)
            {
                strcpy_s(batch[copied], g_queue[g_queueHead].text);
                g_queueHead = (g_queueHead + 1) % kQueueCapacity;
                --g_queueCount;
                ++copied;
            }
            LeaveCriticalSection(&g_lock);

            for (size_t i = 0; i < copied; ++i)
            {
                fwrite(batch[i], 1, strlen(batch[i]), g_logFile);
                fwrite("\r\n", 1, 2, g_logFile);
            }
            if (copied == 0 || !drainAll)
                break;
        } while (true);

        const LONG dropped = InterlockedExchange(&g_droppedEvents, 0);
        if (dropped > 0)
        {
            char warning[160]{};
            sprintf_s(warning, "[logger] WARNING dropped_events=%ld (queue capacity reached)\r\n", dropped);
            fwrite(warning, 1, strlen(warning), g_logFile);
        }
        fflush(g_logFile);
    }

    bool OpenLogFile()
    {
        wchar_t exePath[MAX_PATH]{};
        const DWORD length = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (length == 0 || length >= MAX_PATH)
            return false;

        wchar_t* slash = wcsrchr(exePath, L'\\');
        if (!slash)
            return false;
        *(slash + 1) = L'\0';
        if (wcscat_s(exePath, MAX_PATH, L"MK1AI_RuntimeLog_v2.txt") != 0)
            return false;

        if (_wfopen_s(&g_logFile, exePath, L"ab") != 0 || !g_logFile)
            return false;

        SYSTEMTIME st{};
        GetLocalTime(&st);
        char header[256]{};
        sprintf_s(header,
            "\r\n===== MK1 AI Runtime Logger v0.2 session %04u-%02u-%02u %02u:%02u:%02u =====\r\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        fwrite(header, 1, strlen(header), g_logFile);
        fflush(g_logFile);
        return true;
    }

    bool HasApi(HMODULE module)
    {
        return module && GetProcAddress(module, "MK12HOOK_GetVersion") != nullptr;
    }

    HMODULE FindHostApiModule()
    {
        HMODULE direct = GetModuleHandleW(L"MK1Hook.asi");
        if (HasApi(direct))
            return direct;

        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
        if (snapshot == INVALID_HANDLE_VALUE)
            return nullptr;

        HMODULE found = nullptr;
        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snapshot, &entry))
        {
            do
            {
                if (HasApi(entry.hModule))
                {
                    found = entry.hModule;
                    break;
                }
            } while (Module32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        return found;
    }

    bool ReadMemorySafe(const void* source, void* destination, size_t bytes)
    {
        if (!source || !destination || bytes == 0)
            return false;

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(source, &mbi, sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) || (mbi.Protect & 0xFF) == PAGE_NOACCESS)
            return false;

        const uintptr_t start = reinterpret_cast<uintptr_t>(source);
        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (start < regionStart || start >= regionStart + mbi.RegionSize)
            return false;
        const uintptr_t available = regionStart + mbi.RegionSize - start;
        if (bytes > available)
            return false;

        __try
        {
            memcpy(destination, source, bytes);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    bool ReadAsciiSafe(const char* source, char* destination, size_t capacity, bool allowPathChars)
    {
        if (!source || !destination || capacity < 2)
            return false;

        for (size_t i = 0; i + 1 < capacity; ++i)
        {
            char c = 0;
            if (!ReadMemorySafe(source + i, &c, 1))
                return false;
            if (c == '\0')
            {
                destination[i] = '\0';
                return i > 0;
            }
            const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            const bool digit = c >= '0' && c <= '9';
            const bool common = alpha || digit || c == '_' || c == '-' || c == '.';
            const bool path = c == '/' || c == '\\' || c == ':';
            if (!(common || (allowPathChars && path)))
                return false;
            destination[i] = c;
        }
        destination[capacity - 1] = '\0';
        return false;
    }

    struct RawTArray { void* data; int32_t count; int32_t max; };
#pragma pack(push, 1)
    struct RawFunctionHeader
    {
        int64_t field0;
        const char* functionName;
        void* functionInfo;
        int32_t fields[8];
    };
#pragma pack(pop)
    static_assert(sizeof(RawTArray) == 16, "Unexpected MK1Hook TArray layout");
    static_assert(sizeof(RawFunctionHeader) == 56, "Unexpected MK1Hook MKO function header layout");

    bool ResolveFunctionNameCandidate(void* script, unsigned int functionIndex, char* output, size_t outputSize)
    {
        if (!script || !output || outputSize < 2)
            return false;

        RawTArray functions{};
        const uintptr_t arrayAddress = reinterpret_cast<uintptr_t>(script) + 0xB8; // MKScript::functions
        if (!ReadMemorySafe(reinterpret_cast<const void*>(arrayAddress), &functions, sizeof(functions)))
            return false;
        if (!functions.data || functions.count <= 0 || functions.count > 100000 || functionIndex >= static_cast<unsigned int>(functions.count))
            return false;

        const uintptr_t dataAddress = reinterpret_cast<uintptr_t>(functions.data);
        const uintptr_t offset = static_cast<uintptr_t>(functionIndex) * sizeof(RawFunctionHeader);
        if (offset > UINTPTR_MAX - dataAddress)
            return false;
        const uintptr_t headerAddress = dataAddress + offset;

        RawFunctionHeader header{};
        if (!ReadMemorySafe(reinterpret_cast<const void*>(headerAddress), &header, sizeof(header)))
            return false;

        // The MK1Hook source describes this field as an offset/string-table pointer.
        // Treating it as a C string remains a candidate and is not asserted as semantic truth.
        return ReadAsciiSafe(header.functionName, output, outputSize, false);
    }

    bool RememberScriptName(uintptr_t script, const char* name)
    {
        if (!script || !name || !*name || !g_lockInitialized)
            return false;
        const size_t start = static_cast<size_t>((script >> 4) & (kScriptSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            ScriptRecord& slot = g_scripts[(start + probe) & (kScriptSlots - 1)];
            if (!slot.used || slot.script == script)
            {
                const bool changed = !slot.used || slot.script != script || strcmp(slot.name, name) != 0;
                slot.script = script;
                strcpy_s(slot.name, name);
                slot.used = true;
                LeaveCriticalSection(&g_lock);
                return changed;
            }
        }
        LeaveCriticalSection(&g_lock);
        return false;
    }

    bool FindScriptName(uintptr_t script, char* output, size_t outputSize)
    {
        if (!script || !output || outputSize < 2 || !g_lockInitialized)
            return false;
        const size_t start = static_cast<size_t>((script >> 4) & (kScriptSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            const ScriptRecord& slot = g_scripts[(start + probe) & (kScriptSlots - 1)];
            if (!slot.used)
                break;
            if (slot.script == script)
            {
                strcpy_s(output, outputSize, slot.name);
                LeaveCriticalSection(&g_lock);
                return true;
            }
        }
        LeaveCriticalSection(&g_lock);
        return false;
    }

    bool FirstFunctionLookup(uintptr_t script, unsigned int hash)
    {
        const size_t start = static_cast<size_t>(((script >> 4) ^ (hash * 2654435761u)) & (kLookupSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            LookupRecord& slot = g_functionLookups[(start + probe) & (kLookupSlots - 1)];
            if (!slot.used)
            {
                slot = { script, hash, true };
                LeaveCriticalSection(&g_lock);
                return true;
            }
            if (slot.script == script && slot.hash == hash)
            {
                LeaveCriticalSection(&g_lock);
                return false;
            }
        }
        LeaveCriticalSection(&g_lock);
        return false;
    }

    void RememberAction(uintptr_t action, uintptr_t script, unsigned int functionIndex)
    {
        if (!action)
            return;
        const size_t start = static_cast<size_t>((action >> 4) & (kActionSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            ActionRecord& slot = g_actions[(start + probe) & (kActionSlots - 1)];
            if (!slot.used || slot.action == action)
            {
                slot = { action, script, functionIndex, true };
                LeaveCriticalSection(&g_lock);
                return;
            }
        }
        LeaveCriticalSection(&g_lock);
    }

    bool FindAction(uintptr_t action, ActionRecord& output)
    {
        if (!action)
            return false;
        const size_t start = static_cast<size_t>((action >> 4) & (kActionSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            const ActionRecord& slot = g_actions[(start + probe) & (kActionSlots - 1)];
            if (!slot.used)
                break;
            if (slot.action == action)
            {
                output = slot;
                LeaveCriticalSection(&g_lock);
                return true;
            }
        }
        LeaveCriticalSection(&g_lock);
        return false;
    }

    bool ShouldEmitVariable(uintptr_t script, unsigned int hash, uint64_t value)
    {
        const ULONGLONG now = GetTickCount64();
        const size_t start = static_cast<size_t>(((script >> 4) ^ (hash * 2246822519u)) & (kVariableSlots - 1));
        EnterCriticalSection(&g_lock);
        for (size_t probe = 0; probe < 32; ++probe)
        {
            VariableRecord& slot = g_variables[(start + probe) & (kVariableSlots - 1)];
            if (!slot.used)
            {
                slot = { script, hash, value, now, true };
                LeaveCriticalSection(&g_lock);
                return true;
            }
            if (slot.script == script && slot.hash == hash)
            {
                if (slot.lastEmittedValue == value || now - slot.lastEmitTick < 100)
                {
                    LeaveCriticalSection(&g_lock);
                    return false;
                }
                slot.lastEmittedValue = value;
                slot.lastEmitTick = now;
                LeaveCriticalSection(&g_lock);
                return true;
            }
        }
        LeaveCriticalSection(&g_lock);
        return false;
    }

    void* __fastcall HookGetScript(const char* name, int arg2, int arg3)
    {
        void* result = g_originalGetScript ? g_originalGetScript(name, arg2, arg3) : nullptr;
        if (result && InterlockedCompareExchange(&g_active, 0, 0) != 0)
        {
            char safeName[128]{};
            if (ReadAsciiSafe(name, safeName, sizeof(safeName), true))
            {
                if (RememberScriptName(reinterpret_cast<uintptr_t>(result), safeName))
                {
                    InterlockedIncrement(&g_scriptEvents);
                    QueueEvent("SCRIPT_RESOLVE script=0x%llX name=\"%s\"",
                        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(result)), safeName);
                }
            }
        }
        return result;
    }

    int __fastcall HookGetFunctionId(void* script, unsigned int hash)
    {
        const int index = g_originalGetFunctionId ? g_originalGetFunctionId(script, hash) : -1;
        if (InterlockedCompareExchange(&g_active, 0, 0) != 0 && FirstFunctionLookup(reinterpret_cast<uintptr_t>(script), hash))
        {
            char name[96]{};
            char scriptName[128]{};
            const bool named = index >= 0 && ResolveFunctionNameCandidate(script, static_cast<unsigned int>(index), name, sizeof(name));
            const bool hasScriptName = FindScriptName(reinterpret_cast<uintptr_t>(script), scriptName, sizeof(scriptName));
            InterlockedIncrement(&g_functionEvents);
            if (named && hasScriptName)
                QueueEvent("FUNCTION_HASH_LOOKUP script=0x%llX script_name=\"%s\" hash=0x%08X function_index=%d function_name_candidate=\"%s\"",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), scriptName, hash, index, name);
            else if (named)
                QueueEvent("FUNCTION_HASH_LOOKUP script=0x%llX hash=0x%08X function_index=%d function_name_candidate=\"%s\"",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), hash, index, name);
            else if (hasScriptName)
                QueueEvent("FUNCTION_HASH_LOOKUP script=0x%llX script_name=\"%s\" hash=0x%08X function_index=%d function_name_candidate=<unresolved>",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), scriptName, hash, index);
            else
                QueueEvent("FUNCTION_HASH_LOOKUP script=0x%llX hash=0x%08X function_index=%d function_name_candidate=<unresolved>",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), hash, index);
        }
        return index;
    }

    int64_t __fastcall HookGetVariable(void* script, unsigned int hash)
    {
        const int64_t value = g_originalGetVariable ? g_originalGetVariable(script, hash) : 0;
        if (InterlockedCompareExchange(&g_active, 0, 0) != 0 &&
            ShouldEmitVariable(reinterpret_cast<uintptr_t>(script), hash, static_cast<uint64_t>(value)))
        {
            char scriptName[128]{};
            if (FindScriptName(reinterpret_cast<uintptr_t>(script), scriptName, sizeof(scriptName)))
                QueueEvent("VARIABLE_READ script=0x%llX script_name=\"%s\" hash=0x%08X value_hex=0x%016llX value_signed=%lld",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), scriptName, hash,
                    static_cast<unsigned long long>(static_cast<uint64_t>(value)), static_cast<long long>(value));
            else
                QueueEvent("VARIABLE_READ script=0x%llX hash=0x%08X value_hex=0x%016llX value_signed=%lld",
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(script)), hash,
                    static_cast<unsigned long long>(static_cast<uint64_t>(value)), static_cast<long long>(value));
            InterlockedIncrement(&g_variableEvents);
        }
        return value;
    }

    void __fastcall HookCreateCharacterAction(void* action, void* script, unsigned int functionIndex)
    {
        if (g_originalCreateAction)
            g_originalCreateAction(action, script, functionIndex);

        if (InterlockedCompareExchange(&g_active, 0, 0) != 0)
        {
            const uintptr_t actionAddress = reinterpret_cast<uintptr_t>(action);
            const uintptr_t scriptAddress = reinterpret_cast<uintptr_t>(script);
            RememberAction(actionAddress, scriptAddress, functionIndex);

            char name[96]{};
            char scriptName[128]{};
            const bool named = ResolveFunctionNameCandidate(script, functionIndex, name, sizeof(name));
            const bool hasScriptName = FindScriptName(scriptAddress, scriptName, sizeof(scriptName));
            InterlockedIncrement(&g_actionBuildEvents);
            if (named && hasScriptName)
                QueueEvent("ACTION_BUILD action=0x%llX script=0x%llX script_name=\"%s\" function_index=%u function_name_candidate=\"%s\"",
                    static_cast<unsigned long long>(actionAddress), static_cast<unsigned long long>(scriptAddress), scriptName, functionIndex, name);
            else if (named)
                QueueEvent("ACTION_BUILD action=0x%llX script=0x%llX function_index=%u function_name_candidate=\"%s\"",
                    static_cast<unsigned long long>(actionAddress), static_cast<unsigned long long>(scriptAddress), functionIndex, name);
            else
                QueueEvent("ACTION_BUILD action=0x%llX script=0x%llX function_index=%u function_name_candidate=<unresolved>",
                    static_cast<unsigned long long>(actionAddress), static_cast<unsigned long long>(scriptAddress), functionIndex);
        }
    }

    void __fastcall HookExecuteCharacterAction(void* character, void* action, int mode, int64_t arg)
    {
        if (g_originalExecuteAction)
            g_originalExecuteAction(character, action, mode, arg);

        if (InterlockedCompareExchange(&g_active, 0, 0) != 0)
        {
            ActionRecord record{};
            const bool correlated = FindAction(reinterpret_cast<uintptr_t>(action), record);
            const uintptr_t characterAddress = reinterpret_cast<uintptr_t>(character);
            const uintptr_t actionAddress = reinterpret_cast<uintptr_t>(action);
            if (correlated)
            {
                char name[96]{};
                char scriptName[128]{};
                const bool named = ResolveFunctionNameCandidate(reinterpret_cast<void*>(record.script), record.functionIndex, name, sizeof(name));
                const bool hasScriptName = FindScriptName(record.script, scriptName, sizeof(scriptName));
                if (named && hasScriptName)
                    QueueEvent("EXECUTE_ACTION character=0x%llX action=0x%llX mode=%d arg=0x%016llX script=0x%llX script_name=\"%s\" function_index=%u function_name_candidate=\"%s\"",
                        static_cast<unsigned long long>(characterAddress), static_cast<unsigned long long>(actionAddress), mode,
                        static_cast<unsigned long long>(static_cast<uint64_t>(arg)), static_cast<unsigned long long>(record.script), scriptName, record.functionIndex, name);
                else
                    QueueEvent("EXECUTE_ACTION character=0x%llX action=0x%llX mode=%d arg=0x%016llX script=0x%llX function_index=%u function_name_candidate=<unresolved>",
                        static_cast<unsigned long long>(characterAddress), static_cast<unsigned long long>(actionAddress), mode,
                        static_cast<unsigned long long>(static_cast<uint64_t>(arg)), static_cast<unsigned long long>(record.script), record.functionIndex);
            }
            else
            {
                QueueEvent("EXECUTE_ACTION character=0x%llX action=0x%llX mode=%d arg=0x%016llX correlation=<unresolved>",
                    static_cast<unsigned long long>(characterAddress), static_cast<unsigned long long>(actionAddress), mode,
                    static_cast<unsigned long long>(static_cast<uint64_t>(arg)));
            }
            InterlockedIncrement(&g_actionExecuteEvents);
        }
    }

    uintptr_t ResolvePattern(const char* pattern, const char* label)
    {
        if (!g_getPattern)
            return 0;
        const uintptr_t address = g_getPattern(pattern, 0);
        QueueEvent("PATTERN name=%s status=%s address=0x%llX", label, address ? "found" : "not_found",
            static_cast<unsigned long long>(address));
        return address;
    }

    bool InstallHook(const char* label, const char* pattern, void* detour, void** original)
    {
        const uintptr_t target = ResolvePattern(pattern, label);
        if (!target)
        {
            QueueEvent("HOOK name=%s status=pattern_not_found", label);
            return false;
        }
        const int status = g_createHook(reinterpret_cast<void*>(target), detour, original);
        QueueEvent("HOOK name=%s status=%d", label, status);
        if (status == 0)
        {
            ++g_installedHooks;
            return true;
        }
        return false;
    }
}

extern "C" __declspec(dllexport) const char* GetPluginName() { return "MK1 AI Runtime Logger v0.2"; }
extern "C" __declspec(dllexport) const char* GetPluginProject() { return "MK12HOOK"; }
extern "C" __declspec(dllexport) const char* GetPluginTabName() { return "AI Runtime Logger v2"; }

extern "C" __declspec(dllexport) void OnInitialize()
{
    if (!g_lockInitialized)
    {
        InitializeCriticalSection(&g_lock);
        g_lockInitialized = true;
    }
    if (!OpenLogFile())
    {
        OutputDebugStringA("MK1 AI Runtime Logger v0.2: could not open log file.\n");
        return;
    }

    InterlockedExchange(&g_active, 1);
    HMODULE host = FindHostApiModule();
    if (!host)
    {
        QueueEvent("ERROR host_api_module_not_found");
        InterlockedExchange(&g_active, 0);
        FlushQueue(true);
        return;
    }

    g_getPattern = reinterpret_cast<GetPatternFn>(GetProcAddress(host, "MK12HOOK_GetPattern"));
    g_createHook = reinterpret_cast<CreateHookFn>(GetProcAddress(host, "MK12HOOK_CreateHook"));
    g_getVersion = reinterpret_cast<GetVersionFn>(GetProcAddress(host, "MK12HOOK_GetVersion"));
    g_imguiText = reinterpret_cast<ImGuiTextFn>(GetProcAddress(host, "MK12HOOK_ImGui_Text"));

    if (g_getVersion)
    {
        const char* version = g_getVersion();
        if (version)
            strcpy_s(g_hostVersion, version);
    }

    QueueEvent("LOGGER_START plugin=0.2.0 MK1Hook_version=%s", g_hostVersion);
    if (!g_getPattern || !g_createHook)
    {
        QueueEvent("ERROR required_api_missing get_pattern=%d create_hook=%d", g_getPattern != nullptr, g_createHook != nullptr);
        InterlockedExchange(&g_active, 0);
        FlushQueue(true);
        return;
    }

    // The order matters: metadata hooks populate the map used by EXECUTE_ACTION.
    InstallHook("MKScript_GetScript", kGetScriptPattern, reinterpret_cast<void*>(&HookGetScript), reinterpret_cast<void**>(&g_originalGetScript));
    InstallHook("MKScript_GetFunctionID", kGetFunctionIdPattern, reinterpret_cast<void*>(&HookGetFunctionId), reinterpret_cast<void**>(&g_originalGetFunctionId));
    InstallHook("MKScript_GetVariable", kGetVariablePattern, reinterpret_cast<void*>(&HookGetVariable), reinterpret_cast<void**>(&g_originalGetVariable));
    InstallHook("MKScript_CharacterScriptAction", kCreateCharacterActionPattern, reinterpret_cast<void*>(&HookCreateCharacterAction), reinterpret_cast<void**>(&g_originalCreateAction));
    InstallHook("MKCharacter_ExecuteScript", kExecuteCharacterActionPattern, reinterpret_cast<void*>(&HookExecuteCharacterAction), reinterpret_cast<void**>(&g_originalExecuteAction));

    QueueEvent("LOGGER_READY installed_hooks=%d expected_hooks=5 log_file=MK1AI_RuntimeLog_v2.txt", g_installedHooks);
    FlushQueue(true);
}

extern "C" __declspec(dllexport) void OnFrameTick() { FlushQueue(false); }
extern "C" __declspec(dllexport) void OnFightStartup()
{
    QueueEvent("FIGHT_START");
    FlushQueue(true);
}
extern "C" __declspec(dllexport) void OnShutdown()
{
    QueueEvent("LOGGER_SHUTDOWN");
    InterlockedExchange(&g_active, 0);
    FlushQueue(true);
    if (g_logFile)
    {
        fclose(g_logFile);
        g_logFile = nullptr;
    }
    // MK1Hook 0.5.9 exposes CreateHook but no public RemoveHook/DisableHook export.
    // Do not hot-unload this plugin in a live game; normal process shutdown is expected.
}
extern "C" __declspec(dllexport) void TabFunction()
{
    if (!g_imguiText)
        return;
    g_imguiText("Read-only runtime observer; no game values are modified.");
    g_imguiText("Log: MK1AI_RuntimeLog_v2.txt");
    char line[160]{};
    sprintf_s(line, "MK1Hook API: %s | hooks: %d / 5", g_hostVersion, g_installedHooks);
    g_imguiText(line);
    sprintf_s(line, "Script resolves: %ld | function lookups: %ld", g_scriptEvents, g_functionEvents);
    g_imguiText(line);
    sprintf_s(line, "Variable samples: %ld | action builds: %ld", g_variableEvents, g_actionBuildEvents);
    g_imguiText(line);
    sprintf_s(line, "Action executions: %ld", g_actionExecuteEvents);
    g_imguiText(line);
    g_imguiText("Function names are candidates until checked against mkoasm.");
    g_imguiText("This does not decode every VM opcode / function_t instruction.");
}
