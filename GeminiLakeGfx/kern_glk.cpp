// kern_glk.cpp
// GeminiLakeGfx - Lilu plugin for Intel UHD 600 (Gemini Lake) on macOS Monterey
// Tahap B: observe init/start paths (CSInit, GuCInit, RingInit)
// Tahap C: cut the GuC firmware load chain (IGGuC::loadBinary) on demand
//          -> prevents "Hash data from ME never returned ... retry #50" reboot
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
        return false;
    }

    SYSLOG("init", "GLKGfx: hooked 4 symbols (CSInit, GuCInit, RingInit, GuCLoadBin)");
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