# مبنای فنی نسخهٔ دوم

بررسی روی ZIP سورس MK1Hook ارسالی انجام شد.

- `plugin/PatternSolver.cpp`: امضاهای `PATID_GetScript`، `PATID_MKScript_GetFunctionID`، `PATID_MKScript_GetVariable`، `PATID_MKScript_CharacterScriptAction` و `PATID_MKCharacter_ExecuteScript` را ارائه می‌کند.
- `plugin/API.h` و `plugin/API.cpp`: APIهای `MK12HOOK_GetPattern`، `MK12HOOK_CreateHook` و `MK12HOOK_GetVersion` را export می‌کنند؛ مقدار `MH_OK` برابر صفر است.
- `mk/MKScript.cpp`: `GetScript` با امضای `MKScript* (const char*, int, int)`، `GetFunctionID` با `(MKScript*, unsigned int)` و `GetVariable` با `(MKScript*, unsigned int)` صدا زده می‌شوند.
- `mk/MKScript.cpp`: سازندهٔ `MKScript_CharacterScriptAction` از نظر ورودی‌ها یک شیء Action، یک `MKScript*` و یک `unsigned int function` می‌گیرد.
- `mk/MKCharacter.cpp`: تابع runtime هدف `PATID_MKCharacter_ExecuteScript` با امضای `(MKCharacter*, MKScriptCharacterAction*, int, int64)` صدا زده می‌شود. به همین دلیل نسخهٔ دوم از registry برای پیوند Action ساخته‌شده با اجرای آن استفاده می‌کند.
- `mk/MKScript.h`: `MKScript::functions` در offset `0xB8` قرار دارد و اندازهٔ `mko_function_header_mk12` برابر ۵۶ بایت assert شده است.
- `mk/VMProc.cpp`: `VMProc::GetCurrentFunction()` فقط صفر برمی‌گرداند؛ از این تابع به‌عنوان API واقعی اجرای VM استفاده نشده است.

این یافته‌ها نقطه‌های hook را توجیه می‌کنند، اما به‌تنهایی معنای opcodeها یا تفسیر کامل بایت‌کد را ثابت نمی‌کنند.
