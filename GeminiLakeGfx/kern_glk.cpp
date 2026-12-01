// kern_glk.cpp
// GeminiLakeGfx - Lilu plugin for Intel UHD 600 (Gemini Lake) on macOS Monterey
// Tahap B: observe init/start paths (CSInit, GuCInit, RingInit)
// Tahap C: cut the GuC firmware load chain (IGGuC::loadBinary) on demand
//          -> prevents "Hash data from ME never returned ... retry #50" reboot
// Tahap D: (a) null-guard IGHardwareCommandStreamer5::getLastContextRunTimeNS
//              -> fixes sleep/wake-throttling panic verifyThrottling -> NULL this
//          (b) optional MMIO tracer for ring/forcewake, active with -glktrace
// Merged from: kern_start.cpp + GLKGfx.hpp + GLKGfx.cpp

#include <Headers/kern_api.hpp>
#include <Headers/kern_patcher.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

// ============================================================
// GLKGfx class definition
// ============================================================

class GLKGfx {
public:
    static GLKGfx *callback;

    void init();

    // Dipanggil Lilu saat kext target termuat
    bool processKext(KernelPatcher &patcher, size_t index,
                     mach_vm_address_t address, size_t size);

private:
    // Trampoline pointers — static karena wrapper static
    static mach_vm_address_t orgCSInit;
    static mach_vm_address_t orgGuCInit;
    static mach_vm_address_t orgRingInit;
    static mach_vm_address_t orgGuCLoadBin;

    // Tahap D: pengintai MMIO (aktif hanya dengan -glktrace)
    static mach_vm_address_t orgSafeWrite32;
    static mach_vm_address_t orgSafeRead32;
    static mach_vm_address_t orgForceWakeMT;

    // Tahap D: null-guard streamer yang tidak ada di GLK (dari backtrace panic 07:47)
    static mach_vm_address_t orgLastCtxRunTime;

    // Generic wrappers: teruskan hingga 6 argumen (System V AMD64: RDI, RSI, RDX, RCX, R8, R9)
    // Kembalikan uint64_t untuk preserve register RAX apa adanya.
    // Tahap B hanya mengamati — TIDAK mengubah perilaku.
    static uint64_t wrapCSInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                               uint64_t a5, uint64_t a6);
    static uint64_t wrapGuCInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6);
    static uint64_t wrapRingInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6);
    // Tahap C: titik masuk rantai load firmware GuC/HuC.
    // Kalau -glknofw aktif, wrapper mengembalikan 0 (false) TANPA memanggil original,
    // sehingga loop handshake ME (retry #50) tidak pernah dijalankan.
    static uint64_t wrapGuCLoadBin(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6);

    // Tahap D: observer MMIO + forcewake (pass-through, hanya logging terfilter)
    static uint64_t wrapSafeWrite32(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6);
    static uint64_t wrapSafeRead32(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6);
    static uint64_t wrapForceWakeMT(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6);

    // Tahap D: guard NULL — getLastContextRunTimeNS dipanggil dengan this==NULL
    static uint64_t wrapLastCtxRunTime(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6);

    // Helper logging
    static void logHook(const char *name, uint64_t thisPtr, mach_vm_address_t tramp);
    static void logRet (const char *name, uint64_t thisPtr, uint64_t retVal);
};

// Static member definitions
GLKGfx *GLKGfx::callback = nullptr;
mach_vm_address_t GLKGfx::orgCSInit     = 0;
mach_vm_address_t GLKGfx::orgGuCInit    = 0;
mach_vm_address_t GLKGfx::orgRingInit   = 0;
mach_vm_address_t GLKGfx::orgGuCLoadBin = 0;
mach_vm_address_t GLKGfx::orgSafeWrite32 = 0;
mach_vm_address_t GLKGfx::orgSafeRead32  = 0;
mach_vm_address_t GLKGfx::orgForceWakeMT = 0;
mach_vm_address_t GLKGfx::orgLastCtxRunTime = 0;

// Tahap D: dibaca sekali saat init() dari boot-arg -glktrace
static bool glkTrace = false;

// Batas baris supaya console tidak banjir dan info terakhir tetap kelihatan
static constexpr uint32_t kTraceWriteCap = 400;
static constexpr uint32_t kTraceReadCap  = 600;
static uint32_t traceWriteCount = 0;
static uint32_t traceReadCount  = 0;

// Rentang register yang relevan untuk init ring:
//   0x2000-0x20FF : blok register render command streamer (RING_*)
//   0xA000-0xA2FF : blok forcewake/GT wake
static inline bool glkInterestingReg(uint64_t off) {
    return (off >= 0x2000 && off < 0x2100) || (off >= 0xA000 && off < 0xA300);
}

// Tahap C: dibaca sekali saat init() dari boot-arg -glknofw
static bool glkSkipFirmware = false;

// ============================================================
// TABEL SIMBOL TARGET — Diverifikasi dari binary
// Binary: AppleIntelSKLGraphics.kext v18.0.8 (Mach-O 64-bit x86_64)
// Sumber: C:\Users\Administrator\Documents\apple rve\AppleIntelSKLGraphics.kext
// ============================================================
// 1. IGHardwareRenderCommandStreamer5::init
//    Mangled: _ZN32IGHardwareRenderCommandStreamer54initEP22IOGraphicsAccelerator2P10IOWorkLoopP12IGScheduler5
//    Address: 0x21472
//    Args:    4 (this, IOGraphicsAccelerator2*, IOWorkLoop*, IGScheduler5*) — sesuai System V AMD64
//    Return:  bool (AL) — TERKONFIRMASI: single ret di 0x21520 dengan `mov eax, r14d` (0/1)
//    Status:  FOUND — simbol persis cocok
//
// 2. IGGuC::initWithOptions
//    Mangled: _ZN5IGGuC15initWithOptionsEP22IOGraphicsAccelerator2
//    Address: 0x0F70
//    Args:    2 (this, IOGraphicsAccelerator2*)
//    Return:  bool (AL) — PERKIRAAN: error paths return 0 via `xor eax, eax` di 0x15BD;
//              success path sangat panjang (>5KB), belum ter-trace penuh, tapi pola konsisten
//    Status:  FOUND — simbol persis cocok
//
// 3. IGHardwareRingBufferMain::init
//    Mangled: _ZN24IGHardwareRingBufferMain4initEP17IGHardwareContext
//    Address: 0x6F25E
//    Args:    2 (this, IGHardwareContext*)
//    Return:  int32_t (EAX) — TERKONFIRMASI: `mov eax, r14d` di 0x6F2BC; r14d = hasil call pertama
//    Status:  FOUND — simbol persis cocok
//
// CATATAN: Semua fungsi pakai calling convention System V AMD64 (RDI, RSI, RDX, RCX, R8, R9).
//          Wrapper generik uint64_t(6 args) aman untuk preserve RAX tanpa mengubah perilaku.
//
// 4. IGGuC::loadBinary
//    Mangled: _ZN5IGGuC10loadBinaryEb
//    Address: 0x1FF0
//    Args:    2 (this, bool reload)
//    Return:  bool (AL) — TERKONFIRMASI: satu-satunya `ret` di 0x2DAC mengembalikan EBX;
//              semua jalur gagal menulis `xor ebx, ebx` (0x2B84, 0x2B99, 0x2CC0, 0x2D31)
//    Status:  FOUND — simbol persis cocok
//    Peran:   fungsi ini yang mencetak "Begin Gfx firmware load process" (xref 0x2572),
//              memanggil writeRegAndPoll ke register 0x941C/0xC0F8, lalu loop retry
//              (r13d = 0x32 = 50) dan mencetak "Hash data from ME never returned, ... retry #N".
//              IGGuC::loadFirmware @0x1F8A TAIL-CALL (`jmp 0x1ff0`) ke sini, jadi hook ini
//              menangkap semua jalur load firmware.
// ============================================================

static const char * const kSymCSInit     = "__ZN32IGHardwareRenderCommandStreamer54initEP22IOGraphicsAccelerator2P10IOWorkLoopP12IGScheduler5"; // FOUND
static const char * const kSymGuCInit    = "__ZN5IGGuC15initWithOptionsEP22IOGraphicsAccelerator2";                                    // FOUND
static const char * const kSymRingInit   = "__ZN24IGHardwareRingBufferMain4initEP17IGHardwareContext";                                 // FOUND
static const char * const kSymGuCLoadBin = "__ZN5IGGuC10loadBinaryEb";                                                                 // FOUND

// Tahap D — nama diverifikasi ada di string table AppleIntelSKLGraphics
// (nlist di-strip, tapi strtab masih menyimpan nama-nama ini persis)
static const char * const kSymSafeWrite32  = "__ZN16IntelAccelerator19SafeWriteRegister32Emj";        // FOUND
static const char * const kSymSafeRead32   = "__ZN16IntelAccelerator18SafeReadRegister32Em";         // FOUND
static const char * const kSymForceWakeMT  = "__ZN16IntelAccelerator26SafeForceWakeMultithreadedEbjj"; // FOUND

// Tahap D — null-guard. Diverifikasi dari strtab DAN dari backtrace panic:
// panic 2026-12-01 07:47, RIP = kext_base + 0x22970 (fungsi + 0x4), CR2 = 0x70, RDI = 0
//   IGScheduler5::verifyThrottling + 0xd4  ->  rdi = [r15+0xca0] (tabel streamer per engine)
//   -> entry NULL untuk engine yang tidak ada di Gemini Lake
static const char * const kSymLastCtxRunTime = "__ZNK26IGHardwareCommandStreamer523getLastContextRunTimeNSEh"; // FOUND

// KextInfo untuk AppleIntelSKLGraphics (file-scope, pola WhateverGreen — ASUMSI)
static const char *pathSKL = "/System/Library/Extensions/AppleIntelSKLGraphics.kext/Contents/MacOS/AppleIntelSKLGraphics";
static KernelPatcher::KextInfo kextSKL {
    "com.apple.driver.AppleIntelSKLGraphics", &pathSKL, 1, {true}, {}, KernelPatcher::KextInfo::Unloaded
};

void GLKGfx::init() {
    callback = this;

    // Tahap C: baca boot-arg sekali. Tanpa -glknofw, perilaku tetap Tahap B (pass-through).
    glkSkipFirmware = checkKernelArgument("-glknofw");
    SYSLOG("init", "GLKGfx: -glknofw %s (skip GuC/HuC firmware load %s)",
           glkSkipFirmware ? "present" : "absent",
           glkSkipFirmware ? "ENABLED" : "disabled");

    // Tahap D: pengintai MMIO, opt-in
    glkTrace = checkKernelArgument("-glktrace");
    SYSLOG("init", "GLKGfx: -glktrace %s (MMIO ring/forcewake tracing %s)",
           glkTrace ? "present" : "absent",
           glkTrace ? "ENABLED" : "disabled");

    // Daftarkan callback load — panic kalau gagal (plugin tidak bisa lanjut)
    lilu.onKextLoadForce(&kextSKL, 1,
        [](void *user, KernelPatcher &patcher, size_t index,
           mach_vm_address_t address, size_t size) {
            static_cast<GLKGfx *>(user)->processKext(patcher, index, address, size);
        },
        this);

    SYSLOG("init", "GLKGfx: registered onKextLoadForce for AppleIntelSKLGraphics");
}

bool GLKGfx::processKext(KernelPatcher &patcher, size_t index,
                         mach_vm_address_t address, size_t size) {

    // Safety: -glkoff disables all patching
    if (checkKernelArgument("-glkoff")) {
        DBGLOG("init", "GLKGfx: -glkoff present, skipping patch");
        return true;
    }

    // Cocokkan index dengan loadIndex dari KextInfo file-scope
    if (index != kextSKL.loadIndex) {
        return false; // bukan kext target
    }

    SYSLOG("init", "GLKGfx: SKLGraphics loaded at 0x%llx (size=0x%zx)", address, size);

    // Route requests: simbol -> wrapper + trampoline storage
    KernelPatcher::RouteRequest requests[] = {
        { kSymCSInit,     reinterpret_cast<mach_vm_address_t>(wrapCSInit),     orgCSInit     },
        { kSymGuCInit,    reinterpret_cast<mach_vm_address_t>(wrapGuCInit),    orgGuCInit    },
        { kSymRingInit,   reinterpret_cast<mach_vm_address_t>(wrapRingInit),   orgRingInit   },
        { kSymGuCLoadBin, reinterpret_cast<mach_vm_address_t>(wrapGuCLoadBin), orgGuCLoadBin },
        { kSymSafeWrite32, reinterpret_cast<mach_vm_address_t>(wrapSafeWrite32), orgSafeWrite32 },
        { kSymSafeRead32,  reinterpret_cast<mach_vm_address_t>(wrapSafeRead32),  orgSafeRead32  },
        { kSymForceWakeMT, reinterpret_cast<mach_vm_address_t>(wrapForceWakeMT), orgForceWakeMT },
        { kSymLastCtxRunTime, reinterpret_cast<mach_vm_address_t>(wrapLastCtxRunTime), orgLastCtxRunTime },
    };

    // routeMultipleLong = long jump (safe untuk kernel text)
    bool ok = patcher.routeMultipleLong(index, requests, arrsize(requests), address, size);
    if (!ok) {
        KernelPatcher::Error err = patcher.getError();
        SYSLOG("init", "GLKGfx: routeMultipleLong failed, error=%d", (int)err);
        patcher.clearError();

        // Log missing symbols individually — cek langsung trampoline
        if (!orgCSInit)     SYSLOG("init", "GLKGfx: symbol not found: %s", kSymCSInit);
        if (!orgGuCInit)    SYSLOG("init", "GLKGfx: symbol not found: %s", kSymGuCInit);
        if (!orgRingInit)   SYSLOG("init", "GLKGfx: symbol not found: %s", kSymRingInit);
        if (!orgGuCLoadBin) SYSLOG("init", "GLKGfx: symbol not found: %s", kSymGuCLoadBin);
        if (!orgSafeWrite32) SYSLOG("init", "GLKGfx: symbol not found: %s", kSymSafeWrite32);
        if (!orgSafeRead32)  SYSLOG("init", "GLKGfx: symbol not found: %s", kSymSafeRead32);
        if (!orgForceWakeMT) SYSLOG("init", "GLKGfx: symbol not found: %s", kSymForceWakeMT);
        if (!orgLastCtxRunTime) SYSLOG("init", "GLKGfx: symbol not found: %s", kSymLastCtxRunTime);
        return false;
    }

    SYSLOG("init", "GLKGfx: hooked 8 symbols (CSInit, GuCInit, RingInit, GuCLoadBin, SafeWrite32, SafeRead32, ForceWakeMT, LastCtxRunTime)");
    return true;
}

// ============================================================
// Generic wrappers — preserve all args & return value
// Calling convention: System V AMD64 (RDI, RSI, RDX, RCX, R8, R9)
// Return: RAX passed through unchanged
// Tahap B: HANYA LOG, tidak modifikasi argumen/return
// Tahap C: wrapGuCLoadBin bisa memotong rantai load firmware
// ============================================================
uint64_t GLKGfx::wrapCSInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                            uint64_t a5, uint64_t a6) {
    logHook("CSInit", a1, orgCSInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgCSInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    logRet("CSInit", a1, ret);
    return ret;
}

uint64_t GLKGfx::wrapGuCInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                             uint64_t a5, uint64_t a6) {
    logHook("GuCInit", a1, orgGuCInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgGuCInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    logRet("GuCInit", a1, ret);
    return ret;
}

uint64_t GLKGfx::wrapRingInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                              uint64_t a5, uint64_t a6) {
    logHook("RingInit", a1, orgRingInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgRingInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    logRet("RingInit", a1, ret);
    return ret;
}

// Tahap C: IGGuC::loadBinary(bool reload)
// -glknofw  -> return 0 (false) tanpa memanggil original.
// Efek: "Begin Gfx firmware load process" / handshake ME / retry #50 tidak pernah jalan,
//       dan caller menerima status gagal firmware seperti halnya firmware tidak tersedia.
// Tanpa -glknofw -> pass-through penuh (perilaku Tahap B).
uint64_t GLKGfx::wrapGuCLoadBin(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6) {
    logHook("GuCLoadBin", a1, orgGuCLoadBin);

    if (glkSkipFirmware) {
        SYSLOG("hook", "GLKGfx: GuCLoadBin DILEWATI this=0x%llx reload=0x%llx -> return 0",
               a1, a2);
        return 0;
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgGuCLoadBin);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    logRet("GuCLoadBin", a1, ret);
    return ret;
}

// ------------------------------------------------------------
// Tahap D: pengintai MMIO. Semua pass-through; hanya logging.
// Aktif hanya kalau -glktrace. Tanpa arg itu, wrapper = biaya nol
// (satu perbandingan boolean) dan tidak mencetak apa pun.
// ------------------------------------------------------------
uint64_t GLKGfx::wrapSafeWrite32(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6) {
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeWrite32);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    if (glkTrace && traceWriteCount < kTraceWriteCap && glkInterestingReg(a2)) {
        ++traceWriteCount;
        SYSLOG("trace", "W32 reg=0x%llx val=0x%llx (#%u)", a2, a3, traceWriteCount);
    }
    return ret;
}

uint64_t GLKGfx::wrapSafeRead32(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6) {
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeRead32);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    if (glkTrace && traceReadCount < kTraceReadCap && glkInterestingReg(a2)) {
        ++traceReadCount;
        SYSLOG("trace", "R32 reg=0x%llx val=0x%llx (#%u)", a2, ret, traceReadCount);
    }
    return ret;
}

uint64_t GLKGfx::wrapForceWakeMT(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6) {
    logHook("ForceWakeMT", a1, orgForceWakeMT);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgForceWakeMT);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    logRet("ForceWakeMT", a1, ret);
    return ret;
}

// Tahap D: guard NULL.
// Backtrace panic: verifyThrottling -> getLastContextRunTimeNS dengan this == NULL,
// karena tabel streamer [sched+0xca0] berisi NULL untuk engine yang tidak ada di GLK.
// Fungsi asli sudah mengembalikan 0 kalau pointer internalnya NULL, jadi mengembalikan 0
// untuk this==NULL adalah perilaku yang identik dengan jalur "tidak ada data".
static uint32_t nullGuardHits = 0;

uint64_t GLKGfx::wrapLastCtxRunTime(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6) {
    if (a1 == 0) {
        if (nullGuardHits < 32) {
            ++nullGuardHits;
            SYSLOG("guard", "LastCtxRunTime this=NULL engine=%llu -> return 0 (#%u)", a2, nullGuardHits);
        }
        return 0;
    }
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgLastCtxRunTime);
    return orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
}

void GLKGfx::logHook(const char *name, uint64_t thisPtr, mach_vm_address_t tramp) {
    SYSLOG("hook", "GLKGfx: HOOK %s this=0x%llx tramp=0x%llx", name, thisPtr, tramp);
}

void GLKGfx::logRet(const char *name, uint64_t thisPtr, uint64_t retVal) {
    SYSLOG("hook", "GLKGfx: RET  %s this=0x%llx ret=0x%llx", name, thisPtr, retVal);
}

// ============================================================
// Plugin entry point (from original kern_start.cpp)
// ============================================================

static GLKGfx glkGfx;

static const char *bootargOff[]   = { "-glkoff" };
static const char *bootargDebug[] = { "-glkdbg" };
static const char *bootargBeta[]  = { "-glkbeta" };

PluginConfiguration ADDPR(config) {
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
    bootargOff,   arrsize(bootargOff),
    bootargDebug, arrsize(bootargDebug),
    bootargBeta,  arrsize(bootargBeta),
    KernelVersion::HighSierra,  // 17 = 10.13
    KernelVersion::Monterey,    // 21 = 12.x
    []() { glkGfx.init(); }
};