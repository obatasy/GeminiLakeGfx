#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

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
    "GeminiLakeGfx",
    parseModuleVersion("1.0.0"),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery,
    nullptr, 0,
    nullptr, 0,
    nullptr, 0,
    KernelVersion::Catalina,
    KernelVersion::Monterey,
    []() {
        DBGLOG("GLKGfx", "Plugin GeminiLakeGfx dimuat oleh Lilu!");
        lilu.onKextLoadForce(kextList, arrsize(kextList), processKext);
    }
};
