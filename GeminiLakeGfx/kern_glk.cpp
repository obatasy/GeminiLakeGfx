#include <Headers/plugin_start.hpp>
#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>

static const char *bootargOff[] {
    "-glkoff"
};

static const char *bootargDebug[] {
    "-glkdbg"
};

static const char *bootargBeta[] {
    "-glkbeta"
};

static const char *pathSKLGraphics[] = {
    "/System/Library/Extensions/AppleIntelSKLGraphics.kext/Contents/MacOS/AppleIntelSKLGraphics"
};

static const char *pathSKLFramebuffer[] = {
    "/System/Library/Extensions/AppleIntelSKLGraphicsFramebuffer.kext/Contents/MacOS/AppleIntelSKLGraphicsFramebuffer"
};

static KernelPatcher::KextInfo kextList[] = {
    { "com.apple.driver.AppleIntelSKLGraphics", pathSKLGraphics, arrsize(pathSKLGraphics), {true}, {}, KernelPatcher::KextInfo::Unloaded },
    { "com.apple.driver.AppleIntelSKLGraphicsFramebuffer", pathSKLFramebuffer, arrsize(pathSKLFramebuffer), {true}, {}, KernelPatcher::KextInfo::Unloaded }
};

static void processKext(void *user, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
    DBGLOG("GLKGfx", "Berhasil mendeteksi kext index %lu di alamat 0x%llx!", index, address);
}

PluginConfiguration ADDPR(config) {
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery,
    bootargOff,
    arrsize(bootargOff),
    bootargDebug,
    arrsize(bootargDebug),
    bootargBeta,
    arrsize(bootargBeta),
    KernelVersion::Catalina,
    KernelVersion::Monterey,
    []() {
        DBGLOG("GLKGfx", "Plugin GeminiLakeGfx sukses dimuat oleh Lilu!");
        lilu.onKextLoadForce(kextList, arrsize(kextList), processKext);
    }
};
