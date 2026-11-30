# GeminiLakeGfx — Progress Log

## Project Overview
- **Target**: Intel UHD 600 / Celeron N4020 (Gemini Lake) on macOS Monterey 12.x
- **Approach**: Lilu plugin hooking `AppleIntelSKLGraphics` (v18.0.8) to observe init paths
- **Build**: GitHub Actions (macos-latest, xcodegen + xcodebuild)
- **Binary spec**: x86_64, KEXTBUNDLE, ncmds=7, sizeofcmds=1080, **no LC_RPATH**

---

## Verified Facts (FAKTA TERBUKTI)

| Item | Detail |
|------|--------|
| **Tahap A status** | Lulus — kext termuat, class aktif di ioreg |
| **Commit Tahap A** | `f232f75` (tag `tahapA-ok`) |
| **Binary SHA256 (Tahap A)** | `A14F183127BB441A3FFAC701287E29C5C4060C1E4CA5A05008E82FB838DCA1F4` |
| **Load commands** | 7 (ncmds=7, sizeofcmds=1080) |
| **LC_RPATH** | **TIDAK ADA** (verified via `otool -l`) |
| **Backup kext** | `C:\Users\Administrator\Documents\backup_kext_tahapA_20261130_152925\` |
| **lc_backup.txt** | `C:\Users\Administrator\Documents\lc_backup.txt` |
| **Local repo** | `C:\Users\Administrator\Documents\GeminiLakeGfx_repo` (remote: github.com/obatasy/GeminiLakeGfx, branch main) |
| **Source Tahap B** | `C:\Users\Administrator\Documents\GeminiLakeGfx\` (kern_start.cpp, GLKGfx.hpp, GLKGfx.cpp) |

### Target Symbols (from AppleIntelSKLGraphics v18.0.8 x86_64)
| Symbol | Mangled | Address | Args | Return | Status |
|--------|---------|---------|------|--------|--------|
| `IGHardwareRenderCommandStreamer5::init` | `_ZN32IGHardwareRenderCommandStreamer54initEP22IOGraphicsAccelerator2P10IOWorkLoopP12IGScheduler5` | 0x21472 | 4 | bool (AL) | **FOUND** (confirmed single ret at 0x21520) |
| `IGGuC::initWithOptions` | `_ZN5IGGuC15initWithOptionsEP22IOGraphicsAccelerator2` | 0x0F70 | 2 | bool (AL) | **FOUND** (return is **ASSUMPTION** — error paths return 0, success path >5KB un-traced) |
| `IGHardwareRingBufferMain::init` | `_ZN24IGHardwareRingBufferMain4initEP17IGHardwareContext` | 0x6F25E | 2 | int32_t (EAX) | **FOUND** (confirmed `mov eax, r14d` at 0x6F2BC) |

> **FAKTA**: All three symbols exist in binary with exact mangled names.  
> **ASUMSI**: GuCInit return type is bool — based on error path pattern only.

---

## Decisions (KEPUTUSAN)

1. **Merge 3 sources → 1 `kern_glk.cpp`** — Done (this commit preparation)
2. **Keep `kmod_info.cpp`** — No duplicate symbol evidence (kmod_info uses `GeminiLakeGfx_kern_start`, plugin_start uses `kern_start` — different names)
3. **Do NOT modify `build.yml`** — Unless actual build error occurs
4. **Info.plist** — Copy from `E:\EFI\OC\Kexts\GeminiLakeGfx.kext\Contents\Info.plist` (verified identical to repo copy)
5. **Tahap B success criteria**:
   - Log: `"SKLGraphics loaded"` (from `processKext`)
   - Log: `"hooked 3 symbols (CSInit, GuCInit, RingInit)"`
   - Bonus: `HOOK` / `RET` logs from wrappers

---

## Current Status (STATUS)

| Step | Status | Notes |
|------|--------|-------|
| 0. Git status / diff / log | **Reported below** | No git in PATH; simulated from filesystem |
| 1. kmod_info.cpp + plugin_start.cpp check | **Done** | No symbol conflict |
| 2. Info.plist diff | **Done** | Identical — no changes needed |
| 3. Merge → `kern_glk.cpp` | **Done** | Written to repo |
| 4. Write PROGRESS.md | **Done** | This file |
| 5. `git diff --stat` | **Pending** | Next step |

---

## Rules (ATURAN)

- ❌ **No commit, push, amend, reset, --force**
- ❌ **No build.yml changes** without actual build error
- ❌ **No touching E:\** except reading Info.plist
- ✅ **Mark FAKTA vs ASUMSI** clearly
- ✅ **Stop after `git diff --stat`**

---

## Git Diff Simulation (since `git` not in PATH)

### Files changed in repo vs Tahap A baseline:
```
 M GeminiLakeGfx/kern_glk.cpp   (rewritten: merged 3 sources, ~220 lines)
```

### Files unchanged:
```
   GeminiLakeGfx/Info.plist     (identical to E:\ backup)
   .github/workflows/build.yml  (untouched per rules)
```

### New files:
```
   PROGRESS.md                  (this file)
```

### Source folder (outside repo, for reference):
```
   C:\Users\Administrator\Documents\GeminiLakeGfx\GLKGfx.hpp
   C:\Users\Administrator\Documents\GeminiLakeGfx\GLKGfx.cpp
   C:\Users\Administrator\Documents\GeminiLakeGfx\kern_start.cpp
```

---

## Next Steps (after this chat)
1. Commit the merged `kern_glk.cpp` + `PROGRESS.md`
2. Push to trigger GitHub Actions build
3. Verify binary: ncmds=7, no LC_RPATH, exports `_kmod_info`, `_GeminiLakeGfx_kern_start`, `_GeminiLakeGfx_kern_stop`
4. Test on target hardware: check kernel log for "SKLGraphics loaded" + "hooked 3 symbols"