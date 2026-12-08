// kern_glk.cpp
// GeminiLakeGfx - Lilu plugin for Intel UHD 600 (Gemini Lake) on macOS Monterey
// Tahap B: observe init/start paths (CSInit, GuCInit, RingInit)
// Tahap C: cut the GuC firmware load chain (IGGuC::loadBinary) on demand
//          -> prevents "Hash data from ME never returned ... retry #50" reboot
// Tahap D: (a) null-guard IGHardwareCommandStreamer5::getLastContextRunTimeNS
//              -> fixes sleep/wake-throttling panic verifyThrottling -> NULL this
//          (b) optional MMIO tracer for ring/forcewake, active with -glktrace
// Tahap E: (a) rate-limited hook logging (boot 12/01: console flooded by
//              thousands of HOOK/RET ForceWakeMT, trace hidden)
//          (b) forcewake args logged
// Tahap F: (a) -glkfwok DIHAPUS: premisnya gugur (pemanggil tidak memeriksa
//              nilai balik; fungsi keluar dengan pointer MMIO di RAX, bukan bool)
//          (b) bisect: hook IGHardwareCommandStreamer5::init (0x21522) + enam
//              callee-nya, dengan penghitung per-fungsi. Fungsi yang mencetak
//              ENTER tanpa LEAVE adalah tempat console mati.
//          (c) probe ACK forcewake dipindah ke boot-arg terpisah -glkfwprobe
// Tahap G: probe fwake diperbaiki. Boot 12/02: loop macet = jalur release (en=0),
//          gating lama (a2!=0) membuat probe tak pernah jalan. Sekarang mengukur
//          ACK Apple (0xD84/0xD88/0x130044) DAN kandidat i915 (0xA27C/0xA274/0xA18C)
//          plus register request, pada en=0 maupun en=1.
// Tahap H: probe baca DIRECT MMIO [this+0x11a8]+offset, tanpa SafeRead32. Boot 12/02
//          probe lama cetak header lalu macet di rd() (SafeRegister32 memanggil
//          forcewake lagi -> rekursi ke loop rusak). Ret bukan bool (pointer di RAX).
// Tahap I: log bersih (ForceWakeMT #1-#10 saja, tanpa %2000), nomor urut global
//          ENTER/LEAVE, dan dump register ring SEKALI saat terdeteksi hang (release
//          en=0 berulang identik). Offset ring dari i915_reg.h; yang tak pasti
//          ditandai TIDAK YAKIN.
// Tahap J: trigger dump dipercepat (boot 12/02 Tahap I: dump 1000x tak ketangkap).
//          Dump sekarang di: (1) release en=0 pola reset m1=0x7/m2=0x2, (2) 50x
//          identik, (3) total ForceWakeMT >=10000. Alasan dump dicetak di header.
// Tahap K: log penting (dump, ForceWakeMT #1-10, probe, bisect, init) pindah ke
//          kprintf() supaya TERSIMPAN di log kernel (tahan hard-reset). os_log/
//          SYSLOG hilang saat boot hang di-reset paksa (terbukti: glk_kext.log kosong).
// Tahap L: dump TERJADWAL (-glkdump). Log 12/02 membuktikan trigger Tahap J/K tidak
//          pernah terpenuhi: hanya 10 panggilan ForceWakeMT per boot, semuanya
//          mask2=0x1 (bukan pola reset 0x2), total jauh < 10000 -> HANG DUMP tidak
//          pernah tercetak.
// Tahap M: hasil boot 14:09/14:13/14:15 -> baseline #10 tercetak (RING_CTL=0x0,
//          GT_THREAD_STATUS=0x80030301) tetapi reason=timer+4s.. TIDAK PERNAH
//          muncul, jadi thread_call yang di-enter dari dalam ForceWakeMT tidak
//          dieksekusi. Diganti IOTimerEventSource (workloop sendiri), base MMIO
//          di-cache, header dump dicetak sebelum deref, plus trigger cadangan:
//          dump pra-reset saat RING_CTL ditulis dan dump SafeRead >=5 s.
// Tahap N: audit glk_M.log -> boot 16:28 (Tahap M) tetap tanpa "timer armed"/
//          "timer cb"/"W32 ring"/"safeRead >=5s" selama >=21 menit uptime.
//          IOTimerEventSource yang dibuat di init() juga tidak pernah jalan.
//          Ganti dengan kernel thread (IOCreateThread) yang dibuat LAZY saat
//          accelerator pertama terlihat, cetak START + tick 1-3 s, lalu dump
//          4/9/15/21/30 s. Hasil hook driver (count + lastRet) di-cache dan ikut
//          dicetak, supaya tidak hilang oleh eviction log awal.
// Tahap O: audit glk_N.log -> IOCreateThread OK di 36.412466 tetapi thread tidak
//          pernah mencetak START; log berakhir 36.422666 (END HANG DUMP). Jadi
//          kernel mati total ~10 ms setelah ForceWakeMT #1, bukan masalah timer/
//          penjadwalan. Semua dump >10 ms mustahil. Fokus sekarang: rekam MMIO
//          terakhir SEBELUM mati. logHook/logRet + SafeRead32/SafeWrite32 pindah
//          ke kprintf (pre/post), probe dikecilkan 8->3 reg, dump MMIO #10
//          dihapus (ganti marker) supaya tidak ikut memicu wedge, dan thread
//          tidak lagi melakukan MMIO.
// Tahap A (lanjutan setelah kontrol B): hook IntelAccelerator::SafeForceWake
//          (pembungkus refcount, bukan Multithreaded) untuk merekam RA0 - gSklBase.
//          Tujuannya mengidentifikasi call site LUAR yang memicu
//          SafeForceWakeMultithreaded #17 (yang tidak pernah kembali). Thread dump
//          dibuat lebih awal di init plugin / processKext supaya START/tick
//          tercetak sebelum driver mencapai titik macet. Semua tetap observe-only.
// Tahap A2: log Tahap A tidak tertangkap (log yang dibawa berisi binary safe),
//          jadi hook dilengkapi: (a) RA0+off pada setiap baris ForceWakeMT,
//          (b) PRE-log untuk panggilan #11+ supaya panggilan yang macet di dalam
//              Multithreaded tetap tercetak, (c) hook SafeForceWakeSecure,
//              SafeForceWakeInterrupt, dan SafeForceWakeEb (bool) dengan RA0/off,
//              (d) kegagalan routeMultipleLong dicetak via kprintf + nilai
//              trampoline. Tetap observe-only, tanpa mengubah perilaku driver.
//          FAKTA LC_SYMTAB: Secure=0x14FE8, Interrupt=0x14FA2, Bool=0x14FD8;
//          call langsung ke Multithreaded 0x14C74 di 0xFA22, 0x1504B/0x1505F,
//          dan tail-jmp 0x14FD3.
// Tahap A3: log A2 membuktikan #17 (en=1 mask=0x7 type=1) masuk lewat
//          SafeForceWakeEbj (off=0xFA27) lalu tidak kembali. Disassembly
//          Multithreaded 0x14C74 menunjukkan ia menulis request 0x20002 ke
//          0xA278/0xA270/0xA188 lalu polling ACK 0xD84/0xD88/0x130044 untuk
//          bit 1 (i915_reg.h: FORCEWAKE_*/FORCEWAKE_ACK_*_GEN9). A3 menambah:
//          (a) laporan status route DITUNDA sampai ForceWakeMT pertama, karena
//              baris init A2 tidak tertangkap unified log (logd belum siap),
//          (b) snapshot MMIO tepat SEBELUM #15/#16/#17 supaya domain yang
//              ACK-nya tidak pernah set terlihat langsung. Tetap observe-only.
// Tahap A4: log A3 membuktikan semua 19 hook terpasang (installed=0x7ffff)
//          dan ACK forcewake naik/turun normal di #15/#16, tetapi #17 (pre-state
//          IDENTIK #15) tidak kembali. A4 menambah: (a) POST #17 + baca ACK
//          sesudah orig, untuk membedakan "MT macet" vs "hang setelah #17",
//          (b) refcount this+0x11f0/0x11f4/0x11f8 di #17, (c) counter
//          CSInit/GuCInit/RingInit/GuCLoadBin dicetak di #17 PRE untuk mengganti
//          26 baris HOOK/RET yang di-drop kprintf di celah #16 -> #17.
// Tahap A5: log A4 (kernel window) membuktikan hang BUKAN di forcewake: #17
//          kembali (ack 0x2), lalu GPU tidak pernah mengeksekusi submit pertama
//          (waitForStamp stamp 3, gpu_stamp=0), ring "NOT enabled", RING_CTRL=0,
//          dan recovery membaca 0x20a8 -> 0xffffffff. A4 hanya melihat 1
//          SafeRead/Write (jalur recovery), jadi fase submit buta. Driver punya
//          14 stub debug bawaan dtHook* (no-op, 0x3e5de-0x3e632) yang dipanggil
//          di titik submit/eksekusi/stamp. A5 meng-hook stub itu +
//          IGScheduler4::logRingSetEnabled untuk memetakan jalur submit tanpa
//          mengubah perilaku. Counter per-fungsi dicetak di HANG DUMP (A5CNT),
//          dan log init dipisah per-fungsi (RingInit setelah #17 kini terlihat).
//          Route memakai routeMultipleShort (E9 rel32, 5 byte): pool address
//          slot __TEXT SKL hanya 23 dan A3 sudah memakai 19, sedangkan
//          routeMultipleLong akan jatuh ke patch inline 14 byte yang menimpa
//          stub 6 byte berdempetan. Short tidak memakai slot dan aman.
// Tahap A6: hook observe-only jalur init/submit/wait NYATA (bukan stub):
//          IGHardwareRingBuffer::init, IGHardwareContext::initRing*, updateRingTail,
//          writeDWord, writeStamp, commitStampCommand, IGAccelFIFOChannel::
//          sleepForStamp, IGHardwareCommandStreamer5::dequeueExecList,
//          prepareExecListAndSubmit, submitExecList. Semua pass-through.
// Tahap A7/A7b: marker first-hit tanpa gate + A6BOOTSUM di ForceWakeMT #17.
//          Hasil boot gagal: submit=1, dequeueExecList dipanggil ~129585x
//          (loop menunggu context selesai), sleepForStamp=0 (bukan jalur itu).
// Tahap A8: observe-only execlist/CSB/context. HANG DUMP ditambah register dari
//          laporan Apple sendiri (RCS_EXECLIST_STATUS 0x2234, ELST0/1, PDP0-3,
//          BB_STATE/ADDR/PREEMPT, RENDER_CTX_*, FAULT_REG 0x4094, IPEHR 0x2068).
//          Snapshot LIVE (direct MMIO) di submitExecList & dequeueExecList
//          (n=1/2/10/100/1k/10k/100k) untuk melihat apakah ELST/RING_HEAD
//          bergerak sebelum hang. Juga mencetak apakah -disablegfxpreemption
//          benar-benar ada di boot-args (preemptoff=). Tidak menulis MMIO.
// Tahap A9: instrumentasi tahan-throttle. Temuan A8b: kprintf membuang burst
//          (26 baris hilang antara #16->#17, dan di 04:44 nol baris 37.2-52.3
//          padahal A6CNT rinit=2 dq=129585). Jadi:
//          (a) heartbeat STAT dari hook (bukan thread), maks 1x/3 dtk, membaca
//              counter memori + last enter/leave + last MMIO + caller SFW,
//          (b) FWTRACE: caller offset SafeForceWake per ForceWakeMT (#1..#32),
//          (c) dump thread dijalankan tanpa syarat -glkdump dan mencetak
//              A5CNT/A6CNT + FWTRACE (tetap tanpa MMIO baru),
//          (d) dump delay diperpanjang sampai 90 dtk (jendela restart 50 dtk).
//          Semua tetap observe-only: tidak ada tulis MMIO, tidak ada perubahan
//          nilai balik wrapper.
// Tahap A9b: hasil boot A9 (07/12) -> nol baris A9 sama sekali, kprintf berhenti
//          tepat di A6BOOTSUM (35.158) padahal os_log lanjut sampai freeze
//          (~08:39:43). Jadi A9b menambah jalur os_log (SYSLOG) yang tidak
//          memakai lock kprintf, plus bukti status thread di A6BOOTSUM:
//          thr= (IOCreateThread non-null), att= (percobaan), alive= (thread
//          benar-benar mulai), ticks= (step yang sudah jalan). SYSLOG juga
//          dicetak tepat setelah A6BOOTSUM untuk menguji apakah thread init
//          kembali dari kprintf atau macet di dalamnya.
// Tahap A10: hasil cold boot A9b (09:34) -> instrumentasi A9b TERBUKTI jalan
//          (A9B POSTSUM muncul, alive=1, ticks=8, rinit=2, sub=1, dq jutaan),
//          tetapi gpu_stamp tetap 0 di 69 sampel (~4m50s) -> GPU tidak pernah
//          menyelesaikan submission. FAKTA lain: SYSLOG Lilu = IOLog
//          (Lilu/Sources/kern_util.cpp), jadi A9b tidak menambah jalur log.
//          A10 mengganti SYSSTAT yang duplikat dengan A10SNAP: snapshot
//          read-only register ring render (tail/head/start/ctl/acthd/instdone/
//          ipehr) + execlist (ecs/elst0/elst1) + GT thread status + FW ack,
//          dicetak 1x/3 dtk dari hook. Tujuan: apakah HEAD/ACTHD bergerak.
//          Tetap observe-only: hanya read MMIO.
// Tahap A10b: hasil boot A10 (12/08 04:33) -> boot mati keras di t<=66 s
//          (A9b sampai ~330 s), tanpa satu pun busy timeout, dan A10SNAP tetap
//          tidak masuk unified log (kprintf). Karena glkStatus("FWMT") dipanggil
//          SEBELUM ForceWakeMT acquire, A10SNAP bisa membaca GT saat tidur.
//          A10b: baca hanya RING_CTL/TAIL/HEAD + ACTHD, hanya saat forcewake
//          dipegang (hold>0 setelah orig), sampel t=60/120/180/240/300 s (maks 5),
//          ENTER dicetak sebelum baca supaya titik hang diketahui. Tanpa tulis MMIO.
// Merged from: kern_start.cpp + GLKGfx.hpp + GLKGfx.cpp

#include <Headers/kern_api.hpp>
#include <Headers/kern_patcher.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>
#include <IOKit/IOLib.h>   // kprintf(), IOCreateThread(), IOSleep()
#include <kern/clock.h>        // absolutetime_to_nanoseconds

// Tahap K: log ke kprintf (buffer kernel) supaya TERSIMPAN seperti baris
// AppleIntelSKLGraphics, tahan hard-reset. SYSLOG (os_log) hilang saat boot hang
// di-reset paksa. Signature sengaja sama dengan SYSLOG (kategori diabaikan).
#define GLKKLOG(cat, fmt, ...) kprintf(fmt "\n", ##__VA_ARGS__)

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
    // Tahap A: pembungkus refcount SafeForceWake (bukan Multithreaded)
    static mach_vm_address_t orgSafeForceWake;
    // Tahap A2: tiga pembungkus lain yang juga bisa memicu Multithreaded.
    // Disassembly membuktikan call langsung ke 0x14C74:
    //   0xFA22  di SafeForceWakeEbj          -> type 1
    //   0x1504B/0x1505F di SafeForceWakeSecure -> type = IGHwCsType + 3
    //   0x14FD3 di SafeForceWakeInterrupt    -> type 2
    // SafeForceWakeEb (bool) hanya tail-jmp ke SafeForceWakeEbj (mask 7).
    static mach_vm_address_t orgSafeForceWakeSecure;
    static mach_vm_address_t orgSafeForceWakeInterrupt;
    static mach_vm_address_t orgSafeForceWakeBool;

    // Tahap D: null-guard streamer yang tidak ada di GLK (dari backtrace panic 07:47)
    static mach_vm_address_t orgLastCtxRunTime;

    // Tahap F: bisect. CSInit memanggil IGHardwareCommandStreamer5::init (0x21522),
    // lalu init itu memanggil enam fungsi berikut secara berurutan. Fungsi yang
    // mencetak ENTER tetapi tidak pernah mencetak LEAVE = tempat console mati.
    static mach_vm_address_t orgCSBaseInit;
    static mach_vm_address_t orgHwStatusPage;
    static mach_vm_address_t orgSharedBufVA;
    static mach_vm_address_t orgSpinLock;
    static mach_vm_address_t orgStatsTracker;
    static mach_vm_address_t orgIrqBridge;
    static mach_vm_address_t orgPeriodicTimer;

    // Tahap A5: stub debug driver (no-op) + logRingSetEnabled (fungsi nyata).
    static mach_vm_address_t orgDtSubmitToRing;
    static mach_vm_address_t orgDtSubmitBatch;
    static mach_vm_address_t orgDtWriteStamp;
    static mach_vm_address_t orgDtBeginExec;
    static mach_vm_address_t orgDtEndExec;
    static mach_vm_address_t orgDtComplete;
    static mach_vm_address_t orgDtPrepQ;
    static mach_vm_address_t orgDtSubmitQ;
    static mach_vm_address_t orgDtSwCtxCreate;
    static mach_vm_address_t orgDtSwCtxDestroy;
    static mach_vm_address_t orgLogRingSetEnabled;

    // Tahap A6: jalur init/submit/wait yang SEBENARNYA (execlist + stamp).
    // Semua alamat & prologue diverifikasi dari LC_SYMTAB AppleIntelSKLGraphics
    // 18.0.8; semuanya diawali 0x55 (push rbp), jadi aman untuk E9 rel32 5 byte.
    static mach_vm_address_t orgA6RingInitBase;
    static mach_vm_address_t orgA6InitRingControl;
    static mach_vm_address_t orgA6InitRingRegisters;
    static mach_vm_address_t orgA6InitRingGpuVA;
    static mach_vm_address_t orgA6UpdateRingTail;
    static mach_vm_address_t orgA6WriteDWord;
    static mach_vm_address_t orgA6WriteStamp;
    static mach_vm_address_t orgA6CommitStamp;
    static mach_vm_address_t orgA6SleepForStamp;
    static mach_vm_address_t orgA6DequeueExecList;
    static mach_vm_address_t orgA6PrepareExecList;
    static mach_vm_address_t orgA6SubmitExecList;

    static uint64_t wrapCSBaseInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6);
    static uint64_t wrapHwStatusPage(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6);
    static uint64_t wrapSharedBufVA(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6);
    static uint64_t wrapSpinLock(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6);
    static uint64_t wrapStatsTracker(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6);
    static uint64_t wrapIrqBridge(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6);
    static uint64_t wrapPeriodicTimer(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6);

    // Tahap A5: observer jalur submit/eksekusi/ring-enable.
    static uint64_t wrapDtSubmitToRing(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6);
    static uint64_t wrapDtSubmitBatch(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6);
    static uint64_t wrapDtWriteStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6);
    static uint64_t wrapDtBeginExec(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6);
    static uint64_t wrapDtEndExec(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6);
    static uint64_t wrapDtComplete(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6);
    static uint64_t wrapDtPrepQ(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6);
    static uint64_t wrapDtSubmitQ(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6);
    static uint64_t wrapDtSwCtxCreate(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6);
    static uint64_t wrapDtSwCtxDestroy(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6);
    static uint64_t wrapLogRingSetEnabled(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5, uint64_t a6);

    // Tahap A6: observer jalur init/submit/wait nyata. Pass-through murni.
    static uint64_t wrapA6RingInitBase(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6);
    static uint64_t wrapA6InitRingControl(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5, uint64_t a6);
    static uint64_t wrapA6InitRingRegisters(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                            uint64_t a5, uint64_t a6);
    static uint64_t wrapA6InitRingGpuVA(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                        uint64_t a5, uint64_t a6);
    static uint64_t wrapA6UpdateRingTail(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5, uint64_t a6);
    static uint64_t wrapA6WriteDWord(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6);
    static uint64_t wrapA6WriteStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6);
    static uint64_t wrapA6CommitStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6);
    static uint64_t wrapA6SleepForStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                        uint64_t a5, uint64_t a6);
    static uint64_t wrapA6DequeueExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5, uint64_t a6);
    static uint64_t wrapA6PrepareExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5, uint64_t a6);
    static uint64_t wrapA6SubmitExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5, uint64_t a6);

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
    static uint64_t wrapSafeForceWake(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6);
    static uint64_t wrapSafeForceWakeSecure(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                             uint64_t a5, uint64_t a6);
    static uint64_t wrapSafeForceWakeInterrupt(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                               uint64_t a5, uint64_t a6);
    static uint64_t wrapSafeForceWakeBool(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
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
mach_vm_address_t GLKGfx::orgSafeForceWake = 0;
mach_vm_address_t GLKGfx::orgSafeForceWakeSecure = 0;
mach_vm_address_t GLKGfx::orgSafeForceWakeInterrupt = 0;
mach_vm_address_t GLKGfx::orgSafeForceWakeBool = 0;
mach_vm_address_t GLKGfx::orgLastCtxRunTime = 0;
mach_vm_address_t GLKGfx::orgCSBaseInit = 0;
mach_vm_address_t GLKGfx::orgHwStatusPage = 0;
mach_vm_address_t GLKGfx::orgSharedBufVA = 0;
mach_vm_address_t GLKGfx::orgSpinLock = 0;
mach_vm_address_t GLKGfx::orgStatsTracker = 0;
mach_vm_address_t GLKGfx::orgIrqBridge = 0;
mach_vm_address_t GLKGfx::orgPeriodicTimer = 0;
mach_vm_address_t GLKGfx::orgDtSubmitToRing    = 0;
mach_vm_address_t GLKGfx::orgDtSubmitBatch     = 0;
mach_vm_address_t GLKGfx::orgDtWriteStamp      = 0;
mach_vm_address_t GLKGfx::orgDtBeginExec       = 0;
mach_vm_address_t GLKGfx::orgDtEndExec         = 0;
mach_vm_address_t GLKGfx::orgDtComplete        = 0;
mach_vm_address_t GLKGfx::orgDtPrepQ           = 0;
mach_vm_address_t GLKGfx::orgDtSubmitQ         = 0;
mach_vm_address_t GLKGfx::orgDtSwCtxCreate     = 0;
mach_vm_address_t GLKGfx::orgDtSwCtxDestroy    = 0;
mach_vm_address_t GLKGfx::orgLogRingSetEnabled = 0;
mach_vm_address_t GLKGfx::orgA6RingInitBase     = 0;
mach_vm_address_t GLKGfx::orgA6InitRingControl  = 0;
mach_vm_address_t GLKGfx::orgA6InitRingRegisters = 0;
mach_vm_address_t GLKGfx::orgA6InitRingGpuVA    = 0;
mach_vm_address_t GLKGfx::orgA6UpdateRingTail   = 0;
mach_vm_address_t GLKGfx::orgA6WriteDWord       = 0;
mach_vm_address_t GLKGfx::orgA6WriteStamp       = 0;
mach_vm_address_t GLKGfx::orgA6CommitStamp      = 0;
mach_vm_address_t GLKGfx::orgA6SleepForStamp    = 0;
mach_vm_address_t GLKGfx::orgA6DequeueExecList  = 0;
mach_vm_address_t GLKGfx::orgA6PrepareExecList  = 0;
mach_vm_address_t GLKGfx::orgA6SubmitExecList   = 0;

// Tahap A: base load AppleIntelSKLGraphics. RA0 dari wrapper SafeForceWake
// dikurangi base ini menjadi offset di dalam binary, sehingga call site luar
// bisa dicari langsung lewat disassembly.
static mach_vm_address_t gSklBase = 0;
static mach_vm_address_t gSklEnd  = 0;

// Tahap A: batas baris terpisah supaya baris terakhir sebelum hang tetap muat.
static constexpr uint32_t kSfwLogCap = 256;
static uint32_t sfwCallCount = 0;
static uint32_t sfwRetCount  = 0;
// Tahap A2: penghitung terpisah untuk tiga jalur pembungkus lain. Cap kecil
// supaya buffer kprintf tidak habis oleh jalur yang tidak relevan.
static uint32_t sfwSecureCount = 0;
static uint32_t sfwSecureRetCount = 0;
static uint32_t sfwIntCount = 0;
static uint32_t sfwIntRetCount = 0;
static uint32_t sfwBoolCount = 0;
static uint32_t sfwBoolRetCount = 0;
static constexpr uint32_t kSfwOtherCap = 96;
static uint32_t guCLoadCallCount = 0;

// Tahap A4: counter panggilan fungsi init, dicetak sekali di ForceWakeMT #17
// PRE. Tujuan: menggantikan 26 baris HOOK/RET yang di-drop kprintf di celah
// #16 -> #17, supaya terlihat fungsi init mana yang jalan sebelum hang.
static uint32_t gA4CsInitCalls   = 0;
static uint32_t gA4GuCInitCalls  = 0;
static uint32_t gA4RingInitCalls = 0;
static uint32_t gA4GuCLoadCalls  = 0;
static bool     gA4Post17Done    = false;

// Tahap A5: jalur submit/eksekusi/ring-enable. Stub dtHook* di driver adalah
// no-op (disasm 0x3e5de-0x3e632: push rbp; mov rbp,rsp; pop rbp; ret), jadi
// wrapper TIDAK memanggil trampoline (aman untuk fungsi 7-argumen dan dijamin
// tidak mengubah perilaku). logRingSetEnabled adalah fungsi NYATA -> trampoline.
static uint32_t gA5SubToRing  = 0;
static uint32_t gA5SubBatch   = 0;
static uint32_t gA5WriteStamp = 0;
static uint32_t gA5BeginExec  = 0;
static uint32_t gA5EndExec    = 0;
static uint32_t gA5Complete   = 0;
static uint32_t gA5PrepQ      = 0;
static uint32_t gA5SubmitQ    = 0;
static uint32_t gA5SwCtxCreate  = 0;
static uint32_t gA5SwCtxDestroy = 0;
static uint32_t gA5RingEn     = 0;
static uint32_t gA5RingDis    = 0;
static uint32_t gA5LogTotal   = 0;
static const uint32_t kA5PerFnCap    = 10;
static const uint32_t kA5LogTotalCap = 100;
static bool     gA5RouteOk        = false;
static uint32_t gA5RouteMask      = 0;
static uint32_t gA5RouteReqCount  = 0;

// Tahap A6: penghitung per-fungsi jalur init/submit/wait nyata. Cap dibuat
// longgar supaya panggilan menjelang hang (bukan hanya yang paling awal) tetap
// tercatat; kprintf menyimpan baris TERAKHIR, jadi yang penting adalah event
// tepat sebelum macet. writeDWord dibatasi lebih ketat karena frekuensinya
// tinggi (banyak dword per satu submit).
static uint32_t gA6RingInitBase      = 0;
static uint32_t gA6InitRingControl   = 0;
static uint32_t gA6InitRingRegisters = 0;
static uint32_t gA6InitRingGpuVA     = 0;
static uint32_t gA6UpdateRingTail    = 0;
static uint32_t gA6WriteDWord        = 0;
static uint32_t gA6WriteStamp        = 0;
static uint32_t gA6CommitStamp       = 0;
static uint32_t gA6SleepForStamp     = 0;
static uint32_t gA6DequeueExecList   = 0;
static uint32_t gA6PrepareExecList   = 0;
static uint32_t gA6SubmitExecList    = 0;
static uint32_t gA6LogTotal          = 0;
static const uint32_t kA6PerFnCap      = 128;
static const uint32_t kA6WriteDWordCap = 64;
static const uint32_t kA6LogTotalCap   = 2000;
static bool     gA6RouteOk        = false;
static uint32_t gA6RouteMask      = 0;
static uint32_t gA6RouteReqCount  = 0;

// Tahap A3: status route disimpan saat init lalu dicetak pada ForceWakeMT
// pertama, karena baris init A2 tidak tertangkap unified log (logd belum siap
// saat processKext jalan). Bitmask memakai urutan array `requests` di processKext.
static bool     gA3RouteAttempted = false;
static bool     gA3RouteOk        = false;
static int      gA3RouteErr       = 0;
static uint32_t gA3RouteReqCount  = 0;
static uint32_t gA3RouteMask      = 0;
static bool     gA3RouteReported  = false;
// Tahap A3: snapshot sekali untuk #15, #16, #17 (indeks 0..2).
static bool     gA3FwSnapped[3]   = { false, false, false };

// Tahap D: dibaca sekali saat init() dari boot-arg -glktrace
static bool glkTrace = false;

// Tahap F: probe ACK forcewake dipisah ke boot-arg sendiri (-glkfwprobe),
// supaya bisa dinyalakan/dimatikan tanpa mengubah trace MMIO.
static bool glkFwProbe = false;

// Tahap F: -glkfwok DIHAPUS.
//   Boot 2026-12-01 membuktikan premisnya salah: pemanggil
//   SafeForceWakeMultithreaded tidak memeriksa nilai balik, dan fungsi itu keluar
//   dengan pointer MMIO di RAX (bukan bool). Memaksa "sukses" tidak mengubah apa pun.

// Batas baris supaya console tidak banjir dan info terakhir tetap kelihatan
static constexpr uint32_t kTraceWriteCap = 320;
static constexpr uint32_t kTraceReadCap  = 480;
static uint32_t traceWriteCount = 0;
static uint32_t traceReadCount  = 0;

// Tahap E: dedupe per register. Tanpa ini, poll forcewake/ring menghabiskan
// kuota baris saat init sehingga trace justru kosong tepat di titik macet.
struct TraceSlot { uint64_t reg; uint64_t lastW; uint64_t lastR; uint32_t hasW; uint32_t hasR; };
static TraceSlot traceSlots[48];
static uint32_t  traceSlotCount = 0;

static TraceSlot *traceSlotFor(uint64_t reg) {
    for (uint32_t i = 0; i < traceSlotCount; ++i)
        if (traceSlots[i].reg == reg) return &traceSlots[i];
    if (traceSlotCount >= arrsize(traceSlots)) return nullptr;
    TraceSlot *s = &traceSlots[traceSlotCount++];
    s->reg = reg; s->lastW = 0; s->lastR = 0; s->hasW = 0; s->hasR = 0;
    return s;
}

// Rentang register yang relevan untuk init ring:
//   0x2000-0x20FF : blok register render command streamer (RING_*)
//   0xA000-0xA2FF : blok forcewake/GT wake
static inline bool glkInterestingReg(uint64_t off) {
    return (off >= 0x2000 && off < 0x2100) || (off >= 0xA000 && off < 0xA300);
}

// Tahap I: nomor urut global supaya urutan ENTER/LEAVE jelas
static uint32_t gSeq = 0;
static inline uint32_t nextSeq() { return ++gSeq; }

// Tahap E/I: penghitung panggilan hook init (CSInit, GuCInit, RingInit, GuCLoadBin).
// Tahap I: hanya 6 panggilan pertama per fungsi, lalu diam (console bersih).
static uint32_t hookCallCount = 0;
static inline bool hookLogWanted(uint32_t n) { return n <= 6; }

// Tahap I: ForceWakeMT punya penghitung sendiri -> cetak #1..#10 saja (en=1 & en=0).
static uint32_t fwCallCount = 0;

// Tahap I: deteksi hang = release (en=0) berulang dengan argumen SAMA terus-menerus.
static uint64_t fwLastM1 = 0, fwLastM2 = 0;
static uint32_t fwSameCount = 0;
static bool     ringDumped = false;

// Tahap E: probe register forcewake, tanpa rekursi
static bool     fwProbeBusy = false;
static uint32_t fwFailCount = 0;

// Tahap L/N: dump terjadwal. Aktif hanya dengan -glkdump.
// Tahap M: thread_call DIGANTI IOTimerEventSource. Log 12/02: "dump timer AKTIF"
// tercetak tetapi tidak ada satu pun reason=timer+4s.. -> thread_call yang
// di-enter dari dalam SafeForceWakeMultithreaded tidak pernah dieksekusi
// (konteks driver bisa memegang lock/SPL). Workloop + timer event source punya
// thread sendiri dan penjadwalan dilakukan dari konteks aman.
// Tahap N: audit glk_M.log membuktikan IOTimerEventSource juga TIDAK PERNAH
// jalan (tidak ada "timer armed"/"timer cb" selama >=21 menit). Kernel thread
// dibuat di init plugin (paling awal), dengan percobaan ulang terbatas dari
// processKext / forcewake pertama. Thread mencetak START/tick SEBELUM menyentuh
// MMIO apa pun.
static bool            glkRingTimer = false;
static uint64_t        gAccelThis   = 0;
static uint64_t        gAccelSeenNs = 0;   // waktu accelerator pertama terlihat
static uint64_t        gMmioBase    = 0;   // cache [this+0x11a8], sekali saja
static IOThread        gDumpThread  = nullptr;
static volatile uint32_t gDumpThreadStarted = 0;
static uint32_t        gDumpThreadAttempts  = 0;
static uint32_t        gDumpStep     = 0;
static bool            gPreResetDumped = false;
static bool            gReadDumped     = false;
static uint32_t        gRingWrites     = 0;

// Tahap O: rekam akses MMIO ke kprintf (tahan hard reset). Dibatasi supaya
// buffer kernel (~129 baris) tidak banjir dan baris terakhir tetap terbaca.
// Dipakai hanya kalau -glkdump aktif; tanpa itu tidak ada overhead/log.
static uint32_t gRdLogCount = 0;
static uint32_t gWrLogCount = 0;
static uint32_t gFwLogCount = 0;
static bool     gPass10Logged = false;
static const uint32_t kRdLogCap = 120;
static const uint32_t kWrLogCap = 120;
static const uint32_t kFwLogCap = 40;

static const uint32_t kDumpDelayMs[] = { 4000, 9000, 15000, 21000, 30000, 45000, 60000, 90000 };
static const char * const kDumpLabels[] = {
    "thread+4s", "thread+9s", "thread+15s", "thread+21s", "thread+30s",
    "thread+45s", "thread+60s", "thread+90s"
};

// Tahap I: dump register ring saat hang (direct MMIO, tanpa forcewake)
static void dumpRingOnce(uint64_t thisPtr, const char *reason);

// Tahap A8: snapshot state execlist/context/batch saat runtime (bukan saat hang),
// dibaca direct MMIO (tanpa SafeRead/forcewake). Lihat definisi di bawah.
static void glkA8Snapshot(const char *tag);

static inline uint64_t glkNowNs() {
    // SDK macOS 15: absolutetime_to_nanoseconds(uint64_t, uint64_t *) -> void
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns;
}
static inline uint64_t glkElapsedMs() {
    if (!gAccelSeenNs) return 0;
    uint64_t now = glkNowNs();
    return now > gAccelSeenNs ? (now - gAccelSeenNs) / 1000000ULL : 0;
}

// ============================================================
// Tahap A9: heartbeat STAT. kprintf membuang burst, jadi counter dibaca dari
// memori dan dicetak maksimal 1x per 3 dtk dari dalam hook driver sendiri.
// Tidak ada MMIO baru: semua nilai berasal dari wrapper yang sudah jalan.
// ============================================================
static uint64_t gLastStatusEl = 0;
static uint32_t gStatCount    = 0;
static const char *gLastEnter = "-";
static uint64_t gLastEnterEl  = 0;
static const char *gLastLeave = "-";
static uint64_t gLastLeaveEl  = 0;
static uint64_t gLastWReg = 0, gLastWVal = 0, gLastWEl = 0;
static uint64_t gLastRReg = 0, gLastRVal = 0, gLastREl = 0;
static uint32_t gSfwOffValid = 0;
static uint64_t gSfwOff = 0;

// Tahap A9b: bukti hidup thread dump, dibaca dari hook (A6BOOTSUM/STAT) supaya
// tidak bergantung pada kprintf dari thread itu sendiri.
static volatile uint32_t gThreadAlive = 0;
static volatile uint32_t gThreadTicks = 0;

// Tahap A9: caller SafeForceWake untuk tiap ForceWakeMT (#1..#32).
// gSfwOff diisi wrapSafeForceWake tepat sebelum memanggil orig, sehingga saat
// wrapForceWakeMT dieksekusi (di dalam orig) nilainya adalah pemanggil NYATA
// (bukan 0xfa27 yang selalu menunjuk SafeForceWakeEbj).
// mt = return address ForceWakeMT (harus 0xfa27 = call site di SafeForceWakeEbj),
// off = caller NYATA SafeForceWake (diisi wrapSafeForceWake sebelum orig).
struct FwTraceSlot { uint32_t n; uint32_t en; uint64_t off; uint64_t mt; uint64_t el; };
static const uint32_t kFwTraceMax = 32;
static FwTraceSlot gFwTrace[kFwTraceMax];
static uint32_t    gFwTraceN = 0;

static inline void glkMarkEnter(const char *name) {
    gLastEnter = name; gLastEnterEl = glkElapsedMs();
}
static inline void glkMarkLeave(const char *name) {
    gLastLeave = name; gLastLeaveEl = glkElapsedMs();
}

// ============================================================
// Tahap A10b: probe register ring MINIMAL, hanya saat forcewake DIPEGANG.
//
// Kenapa A10 diganti: boot 2026-12-08 04:33 (A10) mati keras di t<=66 s,
// padahal A9b bertahan sampai t~330 s. glkStatus("FWMT") dipanggil SEBELUM
// ForceWakeMT acquire, jadi A10SNAP bisa membaca register GT saat GT tidur.
// Tahap H sudah mencatat jebakan serupa: baca register tanpa forcewake bisa
// macet. A10b karena itu:
//   (a) hanya membaca saat gA10bFwHold > 0 (di-set setelah orig(en=1) kembali),
//   (b) hanya 4 register: RING_CTL 0x203C, RING_TAIL 0x2030, RING_HEAD 0x2034,
//       ACTHD 0x2074. Offset ini FAKTA dari laporan Apple sendiri
//       (Kernel_2026-12-06-044454_*.gpuRestart: GFXREG_RING_BUFFER_PRB0_TAIL
//       =0x2030, _HEAD=0x2034, RENDERDEBUG_ACTHD=0x2074, RING_CTRL=0x203c),
//   (c) sampel di t=60/120/180/240/300 s (maks 5), lalu probe mati total,
//   (d) ENTER dicetak SEBELUM baca; kalau layar berhenti di ENTER, artinya
//       pembacaan MMIO itu sendiri yang menggantung.
// Tetap tidak menulis MMIO dan tidak mengubah nilai balik driver.
// ============================================================
static volatile int32_t gA10bFwHold  = 0;   // >0 = forcewake dipegang driver
static uint32_t         gA10bSamples = 0;
static uint64_t         gA10bNextEl  = 60000; // ms sejak accelerator terlihat
static bool             gA10bNoSampleLogged = false;
static const uint32_t   kA10bMaxSamples = 5;
static const uint64_t   kA10bStepMs     = 60000;

static void glkA10bRingSnap(uint64_t thisPtr) {
    if (!gAccelSeenNs || gA10bSamples >= kA10bMaxSamples) return;
    // Kunci keselamatan: JANGAN sentuh GT kalau forcewake tidak dipegang.
    if (gA10bFwHold <= 0) return;
    uint64_t el = glkElapsedMs();
    if (el < gA10bNextEl) return;

    uint64_t base = gMmioBase;
    if (base < 0xffff000000000000ULL && thisPtr >= 0xffff000000000000ULL)
        base = *reinterpret_cast<volatile uint64_t *>(thisPtr + 0x11a8);
    if (base < 0xffff000000000000ULL) return;

    ++gA10bSamples;
    gA10bNextEl = el + kA10bStepMs;
    GLKKLOG("ring", "GLKGfx: A10B ENTER #%u t=%llu fw=%d alive=%u ticks=%u rinit=%u sub=%u dq=%u",
            gA10bSamples, (unsigned long long)el, (int)gA10bFwHold,
            gThreadAlive, gThreadTicks, gA6RingInitBase,
            gA6SubmitExecList, gA6DequeueExecList);

    uint32_t ctl   = *reinterpret_cast<volatile uint32_t *>(base + 0x203C);
    uint32_t tail  = *reinterpret_cast<volatile uint32_t *>(base + 0x2030);
    uint32_t head  = *reinterpret_cast<volatile uint32_t *>(base + 0x2034);
    uint32_t acthd = *reinterpret_cast<volatile uint32_t *>(base + 0x2074);

    GLKKLOG("ring", "GLKGfx: A10B OUT #%u ctl=0x%x tail=0x%x head=0x%x acthd=0x%x sisa=%u",
            gA10bSamples, ctl, tail, head, acthd, kA10bMaxSamples - gA10bSamples);
    if (gA10bSamples >= kA10bMaxSamples)
        GLKKLOG("ring", "GLKGfx: A10B STOP %u sampel - baca MMIO dimatikan", gA10bSamples);
}

static void glkStatus(const char *where) {
    if (!gAccelSeenNs) return;
    uint64_t el = glkElapsedMs();
    if (el < gLastStatusEl + 3000) return;
    gLastStatusEl = el;
    ++gStatCount;
    GLKKLOG("stat", "GLKGfx: STAT #%u t=%llu at=%s enter=%s@%llu leave=%s@%llu fw=%u sfwoff=0x%llx/%u W=0x%llx:0x%llx@%llu R=0x%llx:0x%llx@%llu",
            gStatCount, (unsigned long long)el, where, gLastEnter,
            (unsigned long long)gLastEnterEl, gLastLeave,
            (unsigned long long)gLastLeaveEl, fwCallCount,
            (unsigned long long)gSfwOff, gSfwOffValid,
            (unsigned long long)gLastWReg, (unsigned long long)gLastWVal,
            (unsigned long long)gLastWEl, (unsigned long long)gLastRReg,
            (unsigned long long)gLastRVal, (unsigned long long)gLastREl);
    GLKKLOG("stat", "GLKGfx: STATCNT A4 cs=%u guc=%u ring=%u gld=%u | A5 sub=%u bb=%u ws=%u beg=%u end=%u cmp=%u prep=%u qkmd=%u swc=%u swd=%u ringen=%u ringdis=%u | A6 rinit=%u rctl=%u rregs=%u rgpuva=%u rtail=%u wd=%u ws=%u cs=%u slp=%u dq=%u prep=%u sub=%u",
            gA4CsInitCalls, gA4GuCInitCalls, gA4RingInitCalls, gA4GuCLoadCalls,
            gA5SubToRing, gA5SubBatch, gA5WriteStamp, gA5BeginExec, gA5EndExec,
            gA5Complete, gA5PrepQ, gA5SubmitQ, gA5SwCtxCreate, gA5SwCtxDestroy,
            gA5RingEn, gA5RingDis,
            gA6RingInitBase, gA6InitRingControl, gA6InitRingRegisters,
            gA6InitRingGpuVA, gA6UpdateRingTail, gA6WriteDWord, gA6WriteStamp,
            gA6CommitStamp, gA6SleepForStamp, gA6DequeueExecList,
            gA6PrepareExecList, gA6SubmitExecList);
    // Tahap A10b: sampling ring TIDAK di sini. glkStatus dipanggil juga dari
    // ForceWakeMT SEBELUM acquire, jadi register GT bisa dibaca saat GT tidur
    // (tersangka hang A10 di t<=66 s). Sampel diambil di wrapper ForceWakeMT
    // setelah orig(en=1) kembali, lewat gA10bFwHold > 0. Di sini hanya cek
    // kalau sampai t=200 s tidak ada sampel sama sekali, supaya tidak buta.
    if (!gA10bNoSampleLogged && gA10bSamples == 0 && el >= 200000) {
        gA10bNoSampleLogged = true;
        GLKKLOG("ring", "GLKGfx: A10B NOSAMPLE t=%llu fw=%d rinit=%u sub=%u dq=%u (forcewake tidak pernah dipegang / tidak ada sampel)",
                (unsigned long long)el, (int)gA10bFwHold, gA6RingInitBase,
                gA6SubmitExecList, gA6DequeueExecList);
    }
}

// Tahap N: cache hasil hook driver (count + lastRet) supaya tetap terbaca
// walaupun baris init awal sudah ter-evict dari log.
static void dumpHookCache();

// Tahap A9: dipakai dump thread (counter memori, tanpa MMIO).
static void dumpA5A6Counters() {
    GLKKLOG("ring", "GLKGfx:   A5CNT sub=%u bb=%u ws=%u beg=%u end=%u cmp=%u prep=%u qkmd=%u swc=%u swd=%u ringen=%u ringdis=%u",
            gA5SubToRing, gA5SubBatch, gA5WriteStamp, gA5BeginExec, gA5EndExec,
            gA5Complete, gA5PrepQ, gA5SubmitQ, gA5SwCtxCreate, gA5SwCtxDestroy,
            gA5RingEn, gA5RingDis);
    GLKKLOG("ring", "GLKGfx:   A6CNT rinit=%u rctl=%u rregs=%u rgpuva=%u rtail=%u wd=%u ws=%u cs=%u slp=%u dq=%u prep=%u sub=%u",
            gA6RingInitBase, gA6InitRingControl, gA6InitRingRegisters,
            gA6InitRingGpuVA, gA6UpdateRingTail, gA6WriteDWord, gA6WriteStamp,
            gA6CommitStamp, gA6SleepForStamp, gA6DequeueExecList,
            gA6PrepareExecList, gA6SubmitExecList);
}

static void dumpFwTrace() {
    GLKKLOG("ring", "GLKGfx: --- FWTRACE (%u entri) ---", gFwTraceN);
    for (uint32_t i = 0; i < gFwTraceN; ++i) {
        GLKKLOG("ring", "GLKGfx:   FW #%u en=%u sfw=0x%llx mt=0x%llx el=%llu ms",
                gFwTrace[i].n, gFwTrace[i].en,
                (unsigned long long)gFwTrace[i].off,
                (unsigned long long)gFwTrace[i].mt,
                (unsigned long long)gFwTrace[i].el);
        IOSleep(20);   // beri jarak supaya tidak kena throttle kprintf
    }
}

static void glkDumpThreadFunc(void *arg) {
    uint64_t thisPtr = reinterpret_cast<uint64_t>(arg);
    gThreadAlive = 1;

    // Baris pertama: bukti thread benar-benar dijadwalkan, sebelum MMIO apa pun.
    GLKKLOG("ring", "GLKGfx: dump thread START this=0x%llx ring=%d fwprobe=%d trace=%d",
           thisPtr, glkRingTimer ? 1 : 0, glkFwProbe ? 1 : 0, glkTrace ? 1 : 0);
    SYSLOG("ring", "GLKGfx: SYSDUMP thread START this=0x%llx alive=%u",
           thisPtr, gThreadAlive);

    // Tahap A9: kalau thread dibuat sebelum accelerator terlihat, tunggu dulu
    // (maks 120 dtk) supaya step 4/9/... tetap relatif ke accelerator.
    for (uint32_t w = 0; w < 1200 && !gAccelSeenNs; ++w)
        IOSleep(100);

    // Tick 1-3 s: memisahkan "thread tidak jalan" dari "sistem mati <4 s".
    for (uint32_t s = 1; s <= 3; ++s) {
        IOSleep(1000);
        GLKKLOG("ring", "GLKGfx: dump thread tick %u s (el=%llu ms)", s,
               (unsigned long long)glkElapsedMs());
        SYSLOG("ring", "GLKGfx: SYSDUMP tick %u s alive=%u ticks=%u",
               s, gThreadAlive, gThreadTicks);
    }

    // Dump pada 4/9/15/21/30/45/60/90 s sejak accelerator pertama terlihat.
    for (uint32_t i = 0; i < arrsize(kDumpDelayMs); ++i) {
        uint64_t el = glkElapsedMs();
        if (el < kDumpDelayMs[i])
            IOSleep((unsigned)(kDumpDelayMs[i] - el));

        gDumpStep = i;
        ++gThreadTicks;
        GLKKLOG("ring", "GLKGfx: thread dump step=%u (%s) elapsed=%llu ms", i,
               kDumpLabels[i], (unsigned long long)glkElapsedMs());
        SYSLOG("ring", "GLKGfx: SYSDUMP step=%u (%s) el=%llu alive=%u ticks=%u A6 rinit=%u dq=%u sub=%u",
               i, kDumpLabels[i], (unsigned long long)glkElapsedMs(), gThreadAlive,
               gThreadTicks, gA6RingInitBase, gA6DequeueExecList, gA6SubmitExecList);
        // Tahap O: thread TIDAK membaca MMIO. Tahap A9: cetak counter memori
        // tiap step; FWTRACE + hook cache hanya di step pertama (sekali).
        dumpA5A6Counters();
        if (i == 0) {
            dumpFwTrace();
            dumpHookCache();
        }
        if (i == arrsize(kDumpDelayMs) - 1)
            dumpHookCache();
    }
    gDumpThread = nullptr;
}

static inline void glkStartDumpThreadIfNeeded(uint64_t thisPtr) {
    // Tahap A9: TIDAK lagi bergantung pada -glkdump. Thread hanya mencetak
    // counter memori (tanpa MMIO), jadi aman dijalankan di semua boot.
    if (gDumpThreadStarted) return;
    // Maksimal 5 percobaan: init plugin, processKext, forcewake pertama, dst.
    if (gDumpThreadAttempts >= 5) return;
    ++gDumpThreadAttempts;
    gDumpThread = IOCreateThread(glkDumpThreadFunc, reinterpret_cast<void *>(thisPtr));
    if (gDumpThread)
        gDumpThreadStarted = 1;
    GLKKLOG("ring", "GLKGfx: IOCreateThread attempt %u %s",
            gDumpThreadAttempts, gDumpThread ? "OK" : "GAGAL");
}


// Tahap C: dibaca sekali saat init() dari boot-arg -glknofw
static bool glkSkipFirmware = false;

// Tahap A8: apakah -disablegfxpreemption ikut di boot-args. Ini flag yang sama
// yang dibaca driver (string "-disablegfxpreemption" ada di binary
// AppleIntelSKLGraphics). Disimpan supaya A6BOOTSUM bisa membuktikan apakah
// percobaan "preemption off" benar-benar aktif di boot tersebut.
static bool glkPreemptOff = false;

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
// Tahap A: pembungkus refcount. Args (this, bool enable, uint32_t mask).
// Nama mangled diverifikasi dari strtab AppleIntelSKLGraphics; alamat 0xF85A,
// 81 call site langsung. Hook ini yang bisa memberikan RA0 call site LUAR,
// karena wrapper Multithreaded hanya melihat pemanggil internalnya (0xFA27).
static const char * const kSymSafeForceWake = "__ZN16IntelAccelerator13SafeForceWakeEbj";           // FOUND
// Tahap A2 — tiga jalur lain yang bisa memicu Multithreaded. Nama mangled dan
// n_value diverifikasi dari LC_SYMTAB AppleIntelSKLGraphics 18.0.8:
//   __ZN16IntelAccelerator19SafeForceWakeSecureEbj10IGHwCsType = 0x14FE8
//   __ZN16IntelAccelerator22SafeForceWakeInterruptEbj          = 0x14FA2
//   __ZN16IntelAccelerator13SafeForceWakeEb                    = 0x14FD8
// Call langsung ke Multithreaded (0x14C74) dari disassembly:
//   Secure: 0x1504B (en=1) dan 0x1505F (en=0), type = IGHwCsType+3
//   Interrupt: tail-jmp 0x14FD3, type 2
//   SafeForceWakeEbj: call 0xFA22, type 1
//   SafeForceWakeEb: tail-jmp 0x14FE2 ke SafeForceWakeEbj dengan mask 7
static const char * const kSymSafeForceWakeSecure    = "__ZN16IntelAccelerator19SafeForceWakeSecureEbj10IGHwCsType"; // FOUND
static const char * const kSymSafeForceWakeInterrupt = "__ZN16IntelAccelerator22SafeForceWakeInterruptEbj";          // FOUND
static const char * const kSymSafeForceWakeBool      = "__ZN16IntelAccelerator13SafeForceWakeEb";                    // FOUND

// Tahap A5: stub debug bawaan driver AppleIntelSKLGraphics. Semua terdefinisi
// di LC_SYMTAB dan berupa no-op 6 byte (disasm: 55 48 89 e5 5d c3). Alamat:
//   0x3e5de-0x3e632. Nama diambil persis dari string table binary 18.0.8.
static const char * const kSymDtSubmitToRing   = "__Z18dtHookSubmitToRingxjij";            // 0x3e608
static const char * const kSymDtSubmitBatch    = "__Z23dtHookSubmitBatchBufferxjij";       // 0x3e602
static const char * const kSymDtWriteStamp     = "__Z16dtHookWriteStampxjij";              // 0x3e5fc
static const char * const kSymDtBeginExec      = "__Z20dtHookBeginExecOnGPUyxjij";         // 0x3e626
static const char * const kSymDtEndExec        = "__Z18dtHookEndExecOnGPUyxjij";           // 0x3e62c
static const char * const kSymDtComplete       = "__Z21dtHookCompleteExecutejij";          // 0x3e60e
static const char * const kSymDtPrepQ          = "__Z21dtHookPrepareQueueKMDxjjij";        // 0x3e5f0
static const char * const kSymDtSubmitQ        = "__Z20dtHookSubmitQueueKMDxjjijyy";       // 0x3e5f6
static const char * const kSymDtSwCtxCreate    = "__Z19dtHookSwCtxCreationxj";             // 0x3e5e4
static const char * const kSymDtSwCtxDestroy   = "__Z18dtHookSwCtxDestroyxj";              // 0x3e5ea
static const char * const kSymLogRingSetEnabled = "__ZN12IGScheduler417logRingSetEnabledEb"; // 0x6e32

// Tahap A6: jalur init/submit/wait NYATA. Alamat dari LC_SYMTAB 18.0.8, dan
// prologue diverifikasi: semua diawali 0x55 48 89 e5 (push rbp; mov rbp,rsp).
// Catatan penting:
//   - IGHardwareRingBufferMain::init SUDAH di-route A3 (kSymRingInit); A6 hanya
//     mengambil base IGHardwareRingBuffer::init (0x286e2) yang belum disentuh.
//   - submitToRing/sleepForStamp/writeStamp/commitStamp di sini method NYATA,
//     bukan stub dtHook* A5.
static const char * const kSymA6RingInitBase      = "__ZN20IGHardwareRingBuffer4initEP17IGHardwareContext";            // 0x286e2
static const char * const kSymA6InitRingControl   = "__ZN17IGHardwareContext15initRingControlEb";                       // 0x67f0e
static const char * const kSymA6InitRingRegisters = "__ZN17IGHardwareContext17initRingRegistersEv";                     // 0x67e3e
static const char * const kSymA6InitRingGpuVA     = "__ZN17IGHardwareContext25initRingGPUVirtualAddressEv";             // 0x67ed8
static const char * const kSymA6UpdateRingTail    = "__ZN17IGHardwareContext14updateRingTailEj";                        // 0x67f84
static const char * const kSymA6WriteDWord        = "__ZN20IGHardwareRingBuffer10writeDWordEj";                         // 0x28ed0
static const char * const kSymA6WriteStamp        = "__ZN24IGHardwareRingBufferMain10writeStampEjb";                    // 0x6f406
static const char * const kSymA6CommitStamp       = "__ZN24IGHardwareRingBufferMain18commitStampCommandEjb";             // 0x6f2d6
static const char * const kSymA6SleepForStamp     = "__ZN18IGAccelFIFOChannel13sleepForStampEjPj";                      // 0x33080
static const char * const kSymA6DequeueExecList   = "__ZN26IGHardwareCommandStreamer515dequeueExecListEj";              // 0x22e8c
static const char * const kSymA6PrepareExecList   = "__ZN26IGHardwareCommandStreamer524prepareExecListAndSubmitEjjPKj"; // 0x2353a
static const char * const kSymA6SubmitExecList    = "__ZN26IGHardwareCommandStreamer514submitExecListEj";               // 0x220fe

// Tahap D — null-guard. Diverifikasi dari strtab DAN dari backtrace panic:
// panic 2026-12-01 07:47, RIP = kext_base + 0x22970 (fungsi + 0x4), CR2 = 0x70, RDI = 0
//   IGScheduler5::verifyThrottling + 0xd4  ->  rdi = [scheduler+0xca0]
// Disassembly 0x201cb: `mov rdi,[r15+0xca0]` dibaca SEKALI per iterasi dan TIDAK
// diindeks rbx (rbx hanya masuk ke esi sebagai index engine 0..3). Jadi +0xca0
// adalah SATU pointer command streamer, dan nilainya NULL saat interrupt
// context-switch dilayani -> scheduler menerima interrupt sebelum streamer ter-bind.
static const char * const kSymLastCtxRunTime = "__ZNK26IGHardwareCommandStreamer523getLastContextRunTimeNSEh"; // FOUND

// Tahap F — bisect di dalam IGHardwareCommandStreamer5::init (0x21522).
// Nama & alamat diverifikasi persis dari LC_SYMTAB (5109 entri), dan target rel32
// tiap call diverifikasi satu per satu:
//   CSInit 0x21482 -> 0x21522  IGHardwareCommandStreamer5::init(accel, workloop, sched, type)
//   0x215b1 -> 0xe318   IntelAccelerator::getGlobalHardwareStatusPage(IGHwCsType)
//   0x215b9 -> 0x87a44  IGSharedMappedBuffer::getVirtualAddress()
//   0x215d1 -> 0x7cdda  IGSpinLock::withOptions(u32, u32)
//   0x216ed -> 0x80bcc  IGHwCsStatsTracker::withAccelerator(IOGraphicsAccelerator2*)
//   0x21710 -> 0x318ee  IGInterruptBridge::requestEnableCallback(OSObject*, fn)
//   0x21720 -> 0x3e3a6  IGScheduler::enablePeriodicEventTimerInterrupt(source)
// Tujuan: cari yang tidak pernah kembali (LEAVE tidak tercetak).
static const char * const kSymCSBaseInit    = "__ZN26IGHardwareCommandStreamer54initEP22IOGraphicsAccelerator2P10IOWorkLoopP12IGScheduler510IGHwCsType";
static const char * const kSymHwStatusPage  = "__ZN16IntelAccelerator27getGlobalHardwareStatusPageE10IGHwCsType";
static const char * const kSymSharedBufVA   = "__ZNK20IGSharedMappedBuffer17getVirtualAddressEv";
static const char * const kSymSpinLock      = "__ZN10IGSpinLock11withOptionsEjj";
static const char * const kSymStatsTracker  = "__ZN18IGHwCsStatsTracker15withAcceleratorEP22IOGraphicsAccelerator2";
static const char * const kSymIrqBridge     = "__ZN17IGInterruptBridge21requestEnableCallbackEP8OSObjectPFvS1_zE";
static const char * const kSymPeriodicTimer = "__ZN11IGScheduler33enablePeriodicEventTimerInterruptEP22IOInterruptEventSource";

// Tahap A3: urutan nama HARUS sama dengan array `requests` di processKext,
// supaya bitmask instalasi bisa dipetakan kembali ke simbol yang gagal.
static const char * const kA3ReqNames[19] = {
    kSymCSInit, kSymGuCInit, kSymRingInit, kSymGuCLoadBin,
    kSymSafeWrite32, kSymSafeRead32, kSymForceWakeMT, kSymSafeForceWake,
    kSymLastCtxRunTime, kSymCSBaseInit, kSymHwStatusPage, kSymSharedBufVA,
    kSymSpinLock, kSymStatsTracker, kSymIrqBridge, kSymPeriodicTimer,
    kSymSafeForceWakeInterrupt, kSymSafeForceWakeBool, kSymSafeForceWakeSecure
};

// Tahap A5: urutan HARUS sama dengan array a5reqs di processKext.
static const char * const kA5ReqNames[11] = {
    kSymDtSubmitToRing, kSymDtSubmitBatch, kSymDtWriteStamp, kSymDtBeginExec,
    kSymDtEndExec, kSymDtComplete, kSymDtPrepQ, kSymDtSubmitQ,
    kSymDtSwCtxCreate, kSymDtSwCtxDestroy, kSymLogRingSetEnabled
};

// Tahap A6: urutan HARUS sama dengan array a6reqs di processKext (untuk A6MISS).
static const char * const kA6ReqNames[12] = {
    kSymA6RingInitBase, kSymA6InitRingControl, kSymA6InitRingRegisters,
    kSymA6InitRingGpuVA, kSymA6UpdateRingTail, kSymA6WriteDWord,
    kSymA6WriteStamp, kSymA6CommitStamp, kSymA6SleepForStamp,
    kSymA6DequeueExecList, kSymA6PrepareExecList, kSymA6SubmitExecList
};

// KextInfo untuk AppleIntelSKLGraphics (file-scope, pola WhateverGreen — ASUMSI)
static const char *pathSKL = "/System/Library/Extensions/AppleIntelSKLGraphics.kext/Contents/MacOS/AppleIntelSKLGraphics";
static KernelPatcher::KextInfo kextSKL {
    "com.apple.driver.AppleIntelSKLGraphics", &pathSKL, 1, {true}, {}, KernelPatcher::KextInfo::Unloaded
};

void GLKGfx::init() {
    callback = this;

    // Tahap C: baca boot-arg sekali. Tanpa -glknofw, perilaku tetap Tahap B (pass-through).
    glkSkipFirmware = checkKernelArgument("-glknofw");
    GLKKLOG("init", "GLKGfx: -glknofw %s (skip GuC/HuC firmware load %s)",
           glkSkipFirmware ? "present" : "absent",
           glkSkipFirmware ? "ENABLED" : "disabled");

    // Tahap D: pengintai MMIO, opt-in
    glkTrace = checkKernelArgument("-glktrace");
    GLKKLOG("init", "GLKGfx: -glktrace %s (MMIO ring/forcewake tracing %s)",
           glkTrace ? "present" : "absent",
           glkTrace ? "ENABLED" : "disabled");

    // Tahap F: -glkfwok sudah dihapus (premisnya gugur, lihat catatan di atas)

    // Tahap F: probe ACK forcewake, opt-in terpisah
    glkFwProbe = checkKernelArgument("-glkfwprobe");
    GLKKLOG("init", "GLKGfx: -glkfwprobe %s (ACK probe %s)",
           glkFwProbe ? "present" : "absent",
           glkFwProbe ? "ENABLED" : "disabled");

    // Tahap L: dump terjadwal, opt-in
    glkRingTimer = checkKernelArgument("-glkdump");
    GLKKLOG("init", "GLKGfx: -glkdump %s (dump terjadwal %s)",
           glkRingTimer ? "present" : "absent",
           glkRingTimer ? "ENABLED" : "disabled");

    // Tahap A8: flag yang sama dipakai driver untuk mematikan preemption.
    // Kita hanya membaca; nilai dicetak juga di A6BOOTSUM (ForceWakeMT #17).
    glkPreemptOff = checkKernelArgument("-disablegfxpreemption");
    GLKKLOG("init", "GLKGfx: -disablegfxpreemption %s (preemption %s)",
           glkPreemptOff ? "present" : "absent",
           glkPreemptOff ? "OFF" : "default/ON");

    // Tahap A10b: penanda build. Kalau baris ini tidak muncul, binary lama yang
    // terpasang. Tidak bergantung boot-arg apa pun.
    GLKKLOG("init", "GLKGfx: BUILD A10B observe-only (A10B ring snap 60/120/180/240/300s, HANYA saat forcewake held)");

    // Daftarkan callback load — panic kalau gagal (plugin tidak bisa lanjut)
    lilu.onKextLoadForce(&kextSKL, 1,
        [](void *user, KernelPatcher &patcher, size_t index,
           mach_vm_address_t address, size_t size) {
            static_cast<GLKGfx *>(user)->processKext(patcher, index, address, size);
        },
        this);

    SYSLOG("init", "GLKGfx: registered onKextLoadForce for AppleIntelSKLGraphics");

    // Tahap A: buat thread dump SEDINI MUNGKIN di init plugin (bukan menunggu
    // ForceWakeMT #1). Tahap O membuktikan thread yang dibuat di #1 tidak sempat
    // mencetak START sebelum kernel macet. thisPtr=0 karena thread hanya
    // mencetak log/cache (tidak membaca MMIO). Kalau gagal, processKext
    // mencoba sekali lagi.
    // Tahap A9: tidak lagi bergantung -glkdump; thread hanya cetak counter memori.
    glkStartDumpThreadIfNeeded(0);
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

    GLKKLOG("init", "GLKGfx: SKLGraphics loaded at 0x%llx (size=0x%zx)", address, size);

    // Tahap A: simpan base untuk mengubah RA0 wrapper menjadi offset binary.
    gSklBase = address;
    gSklEnd  = address + size;

    // Route requests: simbol -> wrapper + trampoline storage
    KernelPatcher::RouteRequest requests[] = {
        { kSymCSInit,     reinterpret_cast<mach_vm_address_t>(wrapCSInit),     orgCSInit     },
        { kSymGuCInit,    reinterpret_cast<mach_vm_address_t>(wrapGuCInit),    orgGuCInit    },
        { kSymRingInit,   reinterpret_cast<mach_vm_address_t>(wrapRingInit),   orgRingInit   },
        { kSymGuCLoadBin, reinterpret_cast<mach_vm_address_t>(wrapGuCLoadBin), orgGuCLoadBin },
        { kSymSafeWrite32, reinterpret_cast<mach_vm_address_t>(wrapSafeWrite32), orgSafeWrite32 },
        { kSymSafeRead32,  reinterpret_cast<mach_vm_address_t>(wrapSafeRead32),  orgSafeRead32  },
        { kSymForceWakeMT, reinterpret_cast<mach_vm_address_t>(wrapForceWakeMT), orgForceWakeMT },
        { kSymSafeForceWake, reinterpret_cast<mach_vm_address_t>(wrapSafeForceWake), orgSafeForceWake },
        { kSymLastCtxRunTime, reinterpret_cast<mach_vm_address_t>(wrapLastCtxRunTime), orgLastCtxRunTime },
        { kSymCSBaseInit,    reinterpret_cast<mach_vm_address_t>(wrapCSBaseInit),    orgCSBaseInit    },
        { kSymHwStatusPage,  reinterpret_cast<mach_vm_address_t>(wrapHwStatusPage),  orgHwStatusPage  },
        { kSymSharedBufVA,   reinterpret_cast<mach_vm_address_t>(wrapSharedBufVA),   orgSharedBufVA   },
        { kSymSpinLock,      reinterpret_cast<mach_vm_address_t>(wrapSpinLock),      orgSpinLock      },
        { kSymStatsTracker,  reinterpret_cast<mach_vm_address_t>(wrapStatsTracker),  orgStatsTracker  },
        { kSymIrqBridge,     reinterpret_cast<mach_vm_address_t>(wrapIrqBridge),     orgIrqBridge     },
        { kSymPeriodicTimer, reinterpret_cast<mach_vm_address_t>(wrapPeriodicTimer), orgPeriodicTimer },
        // Tahap A2: jalur pembungkus lain. Ditaruh paling akhir supaya hook lama
        // tidak berubah posisi. Secure paling belakang sesuai rencana A2.
        { kSymSafeForceWakeInterrupt, reinterpret_cast<mach_vm_address_t>(wrapSafeForceWakeInterrupt), orgSafeForceWakeInterrupt },
        { kSymSafeForceWakeBool,      reinterpret_cast<mach_vm_address_t>(wrapSafeForceWakeBool),      orgSafeForceWakeBool      },
        { kSymSafeForceWakeSecure,    reinterpret_cast<mach_vm_address_t>(wrapSafeForceWakeSecure),    orgSafeForceWakeSecure    },
    };

    // routeMultipleLong = long jump (safe untuk kernel text)
    bool ok = patcher.routeMultipleLong(index, requests, arrsize(requests), address, size);

    // Tahap A3: rekam status route SEKARANG, cetak nanti pada ForceWakeMT
    // pertama (saat logd sudah aktif). Bitmask memakai urutan `requests`.
    KernelPatcher::Error err = patcher.getError();
    gA3RouteAttempted = true;
    gA3RouteOk        = ok;
    gA3RouteErr       = ok ? 0 : (int)err;
    gA3RouteReqCount  = (uint32_t)arrsize(requests);
    {
        uint32_t m = 0;
        if (orgCSInit)                 m |= 1u << 0;
        if (orgGuCInit)                m |= 1u << 1;
        if (orgRingInit)               m |= 1u << 2;
        if (orgGuCLoadBin)             m |= 1u << 3;
        if (orgSafeWrite32)            m |= 1u << 4;
        if (orgSafeRead32)             m |= 1u << 5;
        if (orgForceWakeMT)            m |= 1u << 6;
        if (orgSafeForceWake)          m |= 1u << 7;
        if (orgLastCtxRunTime)         m |= 1u << 8;
        if (orgCSBaseInit)             m |= 1u << 9;
        if (orgHwStatusPage)           m |= 1u << 10;
        if (orgSharedBufVA)            m |= 1u << 11;
        if (orgSpinLock)               m |= 1u << 12;
        if (orgStatsTracker)           m |= 1u << 13;
        if (orgIrqBridge)              m |= 1u << 14;
        if (orgPeriodicTimer)          m |= 1u << 15;
        if (orgSafeForceWakeInterrupt) m |= 1u << 16;
        if (orgSafeForceWakeBool)      m |= 1u << 17;
        if (orgSafeForceWakeSecure)    m |= 1u << 18;
        gA3RouteMask = m;
    }

    if (!ok) {
        // Tahap A2: kprintf (bukan SYSLOG) supaya tetap tersimpan kalau boot
        // hang di-reset paksa. Cetak trampoline yang paling relevan untuk
        // membuktikan apakah hook terpasang sebagian atau tidak sama sekali.
        GLKKLOG("init", "GLKGfx: routeMultipleLong failed error=%d orgForceWakeMT=0x%llx "
                "orgSafeForceWake=0x%llx orgSafeForceWakeSecure=0x%llx "
                "orgSafeForceWakeInterrupt=0x%llx orgSafeForceWakeBool=0x%llx",
                (int)err, orgForceWakeMT, orgSafeForceWake, orgSafeForceWakeSecure,
                orgSafeForceWakeInterrupt, orgSafeForceWakeBool);
        patcher.clearError();

        // Log missing symbols individually — cek langsung trampoline
        if (!orgCSInit)     GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymCSInit);
        if (!orgGuCInit)    GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymGuCInit);
        if (!orgRingInit)   GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymRingInit);
        if (!orgGuCLoadBin) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymGuCLoadBin);
        if (!orgSafeWrite32) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeWrite32);
        if (!orgSafeRead32)  GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeRead32);
        if (!orgForceWakeMT) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymForceWakeMT);
        if (!orgSafeForceWake) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeForceWake);
        if (!orgLastCtxRunTime) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymLastCtxRunTime);
        if (!orgCSBaseInit)    GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymCSBaseInit);
        if (!orgHwStatusPage)  GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymHwStatusPage);
        if (!orgSharedBufVA)   GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSharedBufVA);
        if (!orgSpinLock)      GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSpinLock);
        if (!orgStatsTracker)  GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymStatsTracker);
        if (!orgIrqBridge)     GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymIrqBridge);
        if (!orgPeriodicTimer) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymPeriodicTimer);
        if (!orgSafeForceWakeSecure)    GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeForceWakeSecure);
        if (!orgSafeForceWakeInterrupt) GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeForceWakeInterrupt);
        if (!orgSafeForceWakeBool)      GLKKLOG("init", "GLKGfx: symbol not found: %s", kSymSafeForceWakeBool);
        return false;
    }

    GLKKLOG("init", "GLKGfx: hooked 19 symbols (CSInit, CSBaseInit, GuCInit, RingInit, GuCLoadBin, "
                   "SafeWrite32, SafeRead32, ForceWakeMT, SafeForceWake, LastCtxRunTime, "
                   "HwStatusPage, SharedBufVA, SpinLock, StatsTracker, IrqBridge, PeriodicTimer, "
                   "SafeForceWakeInterrupt, SafeForceWakeBool, SafeForceWakeSecure)");

    // Tahap A5: route stub submit/eksekusi secara TERPISAH. Kalau gagal, kext
    // tetap jalan dengan 19 hook lama (JANGAN return false). Statusnya dilaporkan
    // bersama A3ROUTE saat ForceWakeMT pertama.
    //
    // WAJIB routeMultipleShort (BUKAN Long). FAKTA dari binary SKL 18.0.8:
    // celah "address slot" __TEXT hanya 0xbc byte = 23 slot (load commands
    // 0x5d0, __text mulai 0x6ac). A3 sudah memakai sampai 19 slot. Long akan
    // kehabisan slot lalu jatuh ke patch inline 14 byte (LongJump =
    // 6 + sizeof(uintptr_t)); stub dtHook* hanya 6 byte dan berdempetan tiap
    // 6 byte, sehingga patch 14 byte pasti menimpa stub tetangga.
    // Short menulis E9 rel32 = 5 byte: byte ke-6 stub tidak tersentuh dan tidak
    // dieksekusi karena jump di byte 0. Tidak memakai slot sama sekali. Kalau
    // jarak kext > +-2GB, routeMultipleShort gagal bersih tanpa patch parsial
    // yang berbahaya (dan kext tetap jalan).
    KernelPatcher::RouteRequest a5reqs[] = {
        { kSymDtSubmitToRing, reinterpret_cast<mach_vm_address_t>(wrapDtSubmitToRing), orgDtSubmitToRing },
        { kSymDtSubmitBatch,  reinterpret_cast<mach_vm_address_t>(wrapDtSubmitBatch),  orgDtSubmitBatch  },
        { kSymDtWriteStamp,   reinterpret_cast<mach_vm_address_t>(wrapDtWriteStamp),   orgDtWriteStamp   },
        { kSymDtBeginExec,    reinterpret_cast<mach_vm_address_t>(wrapDtBeginExec),    orgDtBeginExec    },
        { kSymDtEndExec,      reinterpret_cast<mach_vm_address_t>(wrapDtEndExec),      orgDtEndExec      },
        { kSymDtComplete,     reinterpret_cast<mach_vm_address_t>(wrapDtComplete),     orgDtComplete     },
        { kSymDtPrepQ,        reinterpret_cast<mach_vm_address_t>(wrapDtPrepQ),        orgDtPrepQ        },
        { kSymDtSubmitQ,      reinterpret_cast<mach_vm_address_t>(wrapDtSubmitQ),      orgDtSubmitQ      },
        { kSymDtSwCtxCreate,  reinterpret_cast<mach_vm_address_t>(wrapDtSwCtxCreate),  orgDtSwCtxCreate  },
        { kSymDtSwCtxDestroy, reinterpret_cast<mach_vm_address_t>(wrapDtSwCtxDestroy), orgDtSwCtxDestroy },
        { kSymLogRingSetEnabled, reinterpret_cast<mach_vm_address_t>(wrapLogRingSetEnabled), orgLogRingSetEnabled },
    };
    bool okA5 = patcher.routeMultipleShort(index, a5reqs, arrsize(a5reqs), address, size);
    gA5RouteOk       = okA5;
    gA5RouteReqCount = (uint32_t)arrsize(a5reqs);
    {
        uint32_t m = 0;
        for (size_t i = 0; i < arrsize(a5reqs); ++i)
            if (a5reqs[i].org && *a5reqs[i].org) m |= 1u << i;
        gA5RouteMask = m;
    }
    if (!okA5) {
        GLKKLOG("init", "GLKGfx: A5 short route failed error=%d installed=0x%08x",
                (int)patcher.getError(), gA5RouteMask);
        for (size_t i = 0; i < arrsize(a5reqs); ++i)
            if (a5reqs[i].org && !*a5reqs[i].org)
                GLKKLOG("init", "GLKGfx: A5 symbol not found: %s", kA5ReqNames[i]);
        patcher.clearError();
    } else {
        GLKKLOG("init", "GLKGfx: A5 routed 11 symbols (short) installed=0x%08x", gA5RouteMask);
    }

    // Tahap A6: route jalur init/submit/wait NYATA secara terpisah (short).
    // FAKTA (LC_SYMTAB 18.0.8): ke-12 simbol ada, prologue diawali
    // 0x55 48 89 e5 (push rbp; mov rbp,rsp), dan TIDAK tumpang tindih dengan
    // 19 route A3 maupun 11 route A5 (route ganda = PANIC di Lilu).
    // Short (E9 rel32, 5 byte) dipakai karena tidak memakai address-slot dan
    // hanya menimpa 5 byte pertama; semua target jauh lebih panjang dari itu.
    KernelPatcher::RouteRequest a6reqs[] = {
        { kSymA6RingInitBase,      reinterpret_cast<mach_vm_address_t>(wrapA6RingInitBase),      orgA6RingInitBase      },
        { kSymA6InitRingControl,   reinterpret_cast<mach_vm_address_t>(wrapA6InitRingControl),   orgA6InitRingControl   },
        { kSymA6InitRingRegisters, reinterpret_cast<mach_vm_address_t>(wrapA6InitRingRegisters), orgA6InitRingRegisters },
        { kSymA6InitRingGpuVA,     reinterpret_cast<mach_vm_address_t>(wrapA6InitRingGpuVA),     orgA6InitRingGpuVA     },
        { kSymA6UpdateRingTail,    reinterpret_cast<mach_vm_address_t>(wrapA6UpdateRingTail),    orgA6UpdateRingTail    },
        { kSymA6WriteDWord,        reinterpret_cast<mach_vm_address_t>(wrapA6WriteDWord),        orgA6WriteDWord        },
        { kSymA6WriteStamp,        reinterpret_cast<mach_vm_address_t>(wrapA6WriteStamp),        orgA6WriteStamp        },
        { kSymA6CommitStamp,       reinterpret_cast<mach_vm_address_t>(wrapA6CommitStamp),       orgA6CommitStamp       },
        { kSymA6SleepForStamp,     reinterpret_cast<mach_vm_address_t>(wrapA6SleepForStamp),     orgA6SleepForStamp     },
        { kSymA6DequeueExecList,   reinterpret_cast<mach_vm_address_t>(wrapA6DequeueExecList),   orgA6DequeueExecList   },
        { kSymA6PrepareExecList,   reinterpret_cast<mach_vm_address_t>(wrapA6PrepareExecList),   orgA6PrepareExecList   },
        { kSymA6SubmitExecList,    reinterpret_cast<mach_vm_address_t>(wrapA6SubmitExecList),    orgA6SubmitExecList    },
    };
    bool okA6 = patcher.routeMultipleShort(index, a6reqs, arrsize(a6reqs), address, size);
    gA6RouteOk       = okA6;
    gA6RouteReqCount = (uint32_t)arrsize(a6reqs);
    {
        uint32_t m = 0;
        for (size_t i = 0; i < arrsize(a6reqs); ++i)
            if (a6reqs[i].org && *a6reqs[i].org) m |= 1u << i;
        gA6RouteMask = m;
    }
    if (!okA6) {
        GLKKLOG("init", "GLKGfx: A6 short route failed error=%d installed=0x%08x",
                (int)patcher.getError(), gA6RouteMask);
        for (size_t i = 0; i < arrsize(a6reqs); ++i)
            if (a6reqs[i].org && !*a6reqs[i].org)
                GLKKLOG("init", "GLKGfx: A6 symbol not found: %s", kA6ReqNames[i]);
        patcher.clearError();
    } else {
        GLKKLOG("init", "GLKGfx: A6 routed 12 symbols (short) installed=0x%08x", gA6RouteMask);
    }

    // Tahap A: buat thread dump lebih awal. Init plugin sudah mencobanya;
    // pemanggilan ini hanya jaring pengaman kalau percobaan itu gagal.
    // thisPtr=0 karena thread hanya mencetak log/cache (tidak lagi membaca MMIO).
    // Tahap A9: tidak lagi bergantung -glkdump.
    glkStartDumpThreadIfNeeded(0);
    return true;
}

// ============================================================
// Generic wrappers — preserve all args & return value
// Calling convention: System V AMD64 (RDI, RSI, RDX, RCX, R8, R9)
// Return: RAX passed through unchanged
// Tahap B: HANYA LOG, tidak modifikasi argumen/return
// Tahap C: wrapGuCLoadBin bisa memotong rantai load firmware
// ============================================================

// Tahap A5: log init per-fungsi dengan counter SENDIRI (bukan hookCallCount
// global yang cap 6). Memperbaiki bug A4: RingInit yang dipanggil SETELAH #17
// tidak pernah tercetak karena kuota global sudah habis.
static void a5LogInit(const char *name, uint32_t n, bool enter,
                      uint64_t thisPtr, uint64_t ret) {
    if (!glkRingTimer || n > 8) return;
    if (enter)
        GLKKLOG("a5", "GLKGfx: A5INIT %s ENTER #%u this=0x%llx el=%llu ms",
                name, n, thisPtr, (unsigned long long)glkElapsedMs());
    else
        GLKKLOG("a5", "GLKGfx: A5INIT %s LEAVE #%u this=0x%llx ret=0x%llx el=%llu ms",
                name, n, thisPtr, ret, (unsigned long long)glkElapsedMs());
}

uint64_t GLKGfx::wrapCSInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                            uint64_t a5, uint64_t a6) {
    ++gA4CsInitCalls;
    glkMarkEnter("CSInit");
    glkStatus("CSInit");
    a5LogInit("CSInit", gA4CsInitCalls, true, a1, 0);
    logHook("CSInit", a1, orgCSInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgCSInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    glkMarkLeave("CSInit");
    a5LogInit("CSInit", gA4CsInitCalls, false, a1, ret);
    logRet("CSInit", a1, ret);
    return ret;
}

uint64_t GLKGfx::wrapGuCInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                             uint64_t a5, uint64_t a6) {
    ++gA4GuCInitCalls;
    a5LogInit("GuCInit", gA4GuCInitCalls, true, a1, 0);
    logHook("GuCInit", a1, orgGuCInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgGuCInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    a5LogInit("GuCInit", gA4GuCInitCalls, false, a1, ret);
    logRet("GuCInit", a1, ret);
    return ret;
}

uint64_t GLKGfx::wrapRingInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                              uint64_t a5, uint64_t a6) {
    ++gA4RingInitCalls;
    glkMarkEnter("RingInit");
    glkStatus("RingInit");
    a5LogInit("RingInit", gA4RingInitCalls, true, a1, 0);
    logHook("RingInit", a1, orgRingInit);
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgRingInit);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    glkMarkLeave("RingInit");
    a5LogInit("RingInit", gA4RingInitCalls, false, a1, ret);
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
    ++gA4GuCLoadCalls;
    a5LogInit("GuCLoadBin", gA4GuCLoadCalls, true, a1, 0);
    logHook("GuCLoadBin", a1, orgGuCLoadBin);

    // Tahap A: penanda tanpa batas cache hook (16 baris) supaya terlihat pasti
    // apakah jalur load firmware benar-benar dipanggil atau dilewati.
    if (guCLoadCallCount < 16) {
        ++guCLoadCallCount;
        GLKKLOG("hook", "GLKGfx: GuCLoadBin CALL[#%u] this=0x%llx reload=0x%llx skip=%d el=%llu ms",
                guCLoadCallCount, a1, a2, glkSkipFirmware ? 1 : 0,
                (unsigned long long)glkElapsedMs());
    }

    if (glkSkipFirmware) {
        GLKKLOG("hook", "GLKGfx: GuCLoadBin DILEWATI this=0x%llx reload=0x%llx -> return 0",
               a1, a2);
        a5LogInit("GuCLoadBin", gA4GuCLoadCalls, false, a1, 0);
        return 0;
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgGuCLoadBin);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    a5LogInit("GuCLoadBin", gA4GuCLoadCalls, false, a1, ret);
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
    // Tahap A9: catat MMIO terakhir + heartbeat (tanpa mengubah perilaku).
    gLastWReg = a2; gLastWVal = a3; gLastWEl = glkElapsedMs();
    glkMarkEnter("W32");
    glkStatus("W32");
    // Tahap O: SEMUA tulis MMIO dicatat (pre-orig) supaya akses terakhir
    // sebelum hang tersimpan di kprintf. Dibatasi kWrLogCap baris.
    if (glkRingTimer && gAccelSeenNs && gWrLogCount < kWrLogCap) {
        uint32_t s = ++gWrLogCount;
        if (a2 == 0x2030 || a2 == 0x2038 || a2 == 0x203C)
            ++gRingWrites;
        GLKKLOG("mmio", "GLKGfx: W32[#%u] reg=0x%llx val=0x%llx el=%llu ms",
               s, a2, a3, (unsigned long long)glkElapsedMs());
    }
    if (glkRingTimer && gAccelSeenNs && a2 == 0x203C && !gPreResetDumped && glkElapsedMs() >= 5000) {
        gPreResetDumped = true;
        dumpRingOnce(a1, "pre RING_CTL write (pra-reset)");
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeWrite32);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    if (glkTrace && glkInterestingReg(a2) && traceWriteCount < kTraceWriteCap) {
        TraceSlot *s = traceSlotFor(a2);
        if (s && (!s->hasW || s->lastW != a3)) {
            s->hasW = 1; s->lastW = a3;
            ++traceWriteCount;
            SYSLOG("trace", "W32 reg=0x%llx val=0x%llx (#%u)", a2, a3, traceWriteCount);
        }
    }
    return ret;
}

uint64_t GLKGfx::wrapSafeRead32(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6) {
    // Tahap A9: catat MMIO terakhir + heartbeat (tanpa mengubah perilaku).
    gLastRReg = a2; gLastREl = glkElapsedMs();
    glkMarkEnter("R32");
    glkStatus("R32");
    // Tahap O: cetak offset SEBELUM panggilan asli. Kalau read tidak pernah
    // kembali, baris PRE inilah yang terakhir terlihat -> register yang macet.
    bool logRd = (glkRingTimer && gAccelSeenNs && gRdLogCount < kRdLogCap);
    uint32_t rdSeq = 0;
    if (logRd) {
        rdSeq = ++gRdLogCount;
        GLKKLOG("mmio", "GLKGfx: R32[#%u] reg=0x%llx el=%llu ms PRE",
               rdSeq, a2, (unsigned long long)glkElapsedMs());
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeRead32);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    gLastRVal = ret;

    if (logRd)
        GLKKLOG("mmio", "GLKGfx: R32[#%u] reg=0x%llx -> 0x%llx POST",
               rdSeq, a2, ret);

    // Tahap M: jaring pengaman. Kalau driver masih melakukan SafeRead setelah
    // 5 detik sejak accelerator terlihat, ambil satu snapshot (sekali saja).
    // Ini berjalan di konteks driver, jadi tidak bergantung pada timer.
    if (glkRingTimer && gAccelSeenNs && !gReadDumped && glkElapsedMs() >= 5000) {
        gReadDumped = true;
        dumpRingOnce(a1, "safeRead >=5s");
    }
    if (glkTrace && glkInterestingReg(a2) && traceReadCount < kTraceReadCap) {
        TraceSlot *s = traceSlotFor(a2);
        if (s && (!s->hasR || s->lastR != ret)) {
            s->hasR = 1; s->lastR = ret;
            ++traceReadCount;
            SYSLOG("trace", "R32 reg=0x%llx -> 0x%llx (#%u)", a2, ret, traceReadCount);
        }
    }
    return ret;
}

// Tahap A3: snapshot register forcewake SEBELUM Multithreaded dipanggil.
// Offset request/ACK diambil dari disassembly SafeForceWakeMultithreaded
// (0x14C74): driver menulis 0xA278/0xA270/0xA188 lalu membaca 0xD84/0xD88/
// 0x130044. Nama register mengikuti i915_reg.h:
//   FORCEWAKE_RENDER_GEN9=0xA278, FORCEWAKE_MEDIA_GEN9=0xA270,
//   FORCEWAKE_BLITTER_GEN9=0xA188,
//   FORCEWAKE_ACK_RENDER_GEN9=0xD84, FORCEWAKE_ACK_MEDIA_GEN9=0xD88,
//   FORCEWAKE_ACK_BLITTER_GEN9=0x130044.
// Hanya read; tidak menulis dan tidak mengubah state driver.
static void glkA3FwSnapshot(uint32_t n, uint64_t thisPtr, uint64_t en,
                            uint64_t mask, uint64_t type) {
    uint64_t base = gMmioBase;
    if (base < 0xffff000000000000ULL && thisPtr >= 0xffff000000000000ULL)
        base = *reinterpret_cast<volatile uint64_t *>(thisPtr + 0x11a8);

    uint32_t bit  = 1u << (uint32_t)(type & 31);
    uint32_t want = (en != 0) ? bit : 0;

    if (base < 0xffff000000000000ULL) {
        GLKKLOG("fwake", "GLKGfx: A3SNAP #%u en=%llu m=0x%llx type=%llu mmio=invalid",
                n, en, mask, type);
        return;
    }

    uint32_t reqR = *reinterpret_cast<volatile uint32_t *>(base + 0xA278);
    uint32_t reqM = *reinterpret_cast<volatile uint32_t *>(base + 0xA270);
    uint32_t reqB = *reinterpret_cast<volatile uint32_t *>(base + 0xA188);
    uint32_t ackR = *reinterpret_cast<volatile uint32_t *>(base + 0xD84);
    uint32_t ackM = *reinterpret_cast<volatile uint32_t *>(base + 0xD88);
    uint32_t ackB = *reinterpret_cast<volatile uint32_t *>(base + 0x130044);

    GLKKLOG("fwake", "GLKGfx: A3SNAP #%u en=%llu m=0x%llx type=%llu want=0x%x",
            n, en, mask, type, want);
    GLKKLOG("fwake", "GLKGfx:   req R=0x%x M=0x%x B=0x%x", reqR, reqM, reqB);
    GLKKLOG("fwake", "GLKGfx:   ack R=0x%x M=0x%x B=0x%x match(R=%u M=%u B=%u)",
            ackR, ackM, ackB,
            ((ackR & bit) == want) ? 1u : 0u,
            ((ackM & bit) == want) ? 1u : 0u,
            ((ackB & bit) == want) ? 1u : 0u);
}

// Tahap E/F/G/H: forcewake.
//   a1 = this, a2 = enable(bool), a3 = mask1, a4 = mask2 (symbol Ebjj).
//   NILAI BALIK = pointer (base MMIO [this+0x11a8] di RAX), BUKAN bool. Low byte
//   0x00 cuma karena align; tidak bisa dipakai menebak sukses/gagal. Karena itu
//   -glkfwok dihapus, dan status nyata dibaca dari register ACK via direct MMIO.
//   [this+0x11a8] = base MMIO (terkonfirmasi disassembly 0x14c74:
//   mov rax,[rbx+0x11a8] lalu baca [rax+0xd84]).
//   Register ACK (dugaan dari disassembly 0x14c74):
//     0xD84 ack render (setelah tulis 0xA278)
//     0xD88 ack media  (setelah tulis 0xA270)
//     0x130044 ack blitter (setelah tulis 0xA188)
//   Tahap H: dibaca langsung dari MMIO (base+offset), TANPA SafeRead32/forcewake,
//   supaya tidak rekursi ke loop forcewake yang sedang rusak.
uint64_t GLKGfx::wrapForceWakeMT(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6) {
    ++fwCallCount;
    // Tahap A9: heartbeat + rekam caller SafeForceWake NYATA untuk MT ini.
    glkMarkEnter("FWMT");
    glkStatus("FWMT");
    if (gFwTraceN < kFwTraceMax) {
        uint64_t mtRA = reinterpret_cast<uint64_t>(__builtin_return_address(0));
        bool mtIn = (gSklBase != 0) && (mtRA >= gSklBase) && (mtRA < gSklEnd);
        FwTraceSlot *t = &gFwTrace[gFwTraceN++];
        t->n = fwCallCount; t->en = (uint32_t)a2;
        t->off = gSfwOff; t->mt = mtIn ? (mtRA - gSklBase) : 0;
        t->el = glkElapsedMs();
    }
    bool wantLog = (fwCallCount <= 10);

    // Tahap A3: laporan status route ditunda sampai panggilan pertama yang
    // PASTI tertangkap log. Baris init A2 hilang karena logd belum siap saat
    // processKext jalan. Cetak sekali saja.
    if (!gA3RouteReported && gA3RouteAttempted) {
        gA3RouteReported = true;
        GLKKLOG("init", "GLKGfx: A3ROUTE ok=%d err=%d reqs=%u installed=0x%05x",
                gA3RouteOk ? 1 : 0, gA3RouteErr, gA3RouteReqCount, gA3RouteMask);
        for (uint32_t i = 0; i < gA3RouteReqCount && i < 19; ++i) {
            if (!(gA3RouteMask & (1u << i)))
                GLKKLOG("init", "GLKGfx: A3MISS idx=%u sym=%s", i, kA3ReqNames[i]);
        }
        // Tahap A5: status route stub submit/eksekusi (dipisah dari A3).
        GLKKLOG("init", "GLKGfx: A5ROUTE ok=%d reqs=%u installed=0x%08x",
                gA5RouteOk ? 1 : 0, gA5RouteReqCount, gA5RouteMask);
        for (uint32_t i = 0; i < gA5RouteReqCount && i < 11; ++i) {
            if (!(gA5RouteMask & (1u << i)))
                GLKKLOG("init", "GLKGfx: A5MISS idx=%u sym=%s", i, kA5ReqNames[i]);
        }
        // Tahap A6: status route jalur init/submit/wait nyata.
        GLKKLOG("init", "GLKGfx: A6ROUTE ok=%d reqs=%u installed=0x%08x",
                gA6RouteOk ? 1 : 0, gA6RouteReqCount, gA6RouteMask);
        for (uint32_t i = 0; i < gA6RouteReqCount && i < 12; ++i) {
            if (!(gA6RouteMask & (1u << i)))
                GLKKLOG("init", "GLKGfx: A6MISS idx=%u sym=%s", i, kA6ReqNames[i]);
        }
    }

    // Tahap A2: RA0 di sini adalah pemanggil LANGSUNG Multithreaded di dalam
    // driver. Dari disassembly, nilai yang mungkin:
    //   0xFA27        -> SafeForceWakeEbj (type 1)
    //   0x1504B/0x1505F -> SafeForceWakeSecure (type = IGHwCsType+3)
    //   0x14FD3       -> SafeForceWakeInterrupt (type 2)
    uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    bool inSkl = (gSklBase != 0) && (ra >= gSklBase) && (ra < gSklEnd);
    uint64_t off = inSkl ? (ra - gSklBase) : 0;

    // Tahap A2: panggilan ke-11+ dicatat SEBELUM orig. Wrapper lama mencetak
    // setelah orig, jadi panggilan yang benar-benar macet di dalam
    // Multithreaded tidak pernah tercetak (sebabnya #17 jadi baris terakhir).
    // PRE memastikan panggilan berikutnya tetap terekam walau tidak kembali.
    bool preLog = (!wantLog && gAccelSeenNs && gFwLogCount < kFwLogCap);
    if (preLog) {
        ++gFwLogCount;
        if (inSkl)
            GLKKLOG("hook", "GLKGfx: [#%u] ForceWakeMT #%u PRE this=0x%llx en=%llu mask1=0x%llx mask2=0x%llx ra=0x%llx off=0x%llx el=%llu ms",
                    nextSeq(), fwCallCount, a1, a2, a3, a4, ra, off, (unsigned long long)glkElapsedMs());
        else
            GLKKLOG("hook", "GLKGfx: [#%u] ForceWakeMT #%u PRE this=0x%llx en=%llu mask1=0x%llx mask2=0x%llx ra=0x%llx off=NA el=%llu ms",
                    nextSeq(), fwCallCount, a1, a2, a3, a4, ra, (unsigned long long)glkElapsedMs());
    }

    // Tahap A3: snapshot MMIO tepat SEBELUM #15/#16/#17. #17 adalah panggilan
    // terakhir yang masuk di log A2 (en=1, m=0x7, type=1) dan tidak kembali.
    // Nilai ACK di sini menunjukkan domain mana yang belum "match" sehingga
    // loop polling di Multithreaded akan berputar.
    if (fwCallCount >= 15 && fwCallCount <= 17) {
        uint32_t si = (uint32_t)(fwCallCount - 15);
        if (!gA3FwSnapped[si]) {
            gA3FwSnapped[si] = true;
            glkA3FwSnapshot((uint32_t)fwCallCount, a1, a2, a3, a4);
        }
    }

    // Tahap A4: di #17 cetak refcount domain + counter fungsi init. Refcount
    // dibaca SEBELUM orig; pada titik ini SafeForceWakeEbj sudah menaikkan
    // ketiganya (0->1), jadi nilai yang diharapkan 1/1/1. Kalau ada yang != 1,
    // berarti refcount tidak seimbang. Counter menunjukkan fungsi init mana yang
    // jalan di celah #16 -> #17 (26 baris HOOK/RET yang di-drop kprintf).
    if (fwCallCount == 17) {
        uint64_t rcR = 0, rcM = 0, rcB = 0;
        if (a1 >= 0xffff000000000000ULL) {
            rcR = *reinterpret_cast<volatile uint32_t *>(a1 + 0x11f0);
            rcM = *reinterpret_cast<volatile uint32_t *>(a1 + 0x11f4);
            rcB = *reinterpret_cast<volatile uint32_t *>(a1 + 0x11f8);
        }
        GLKKLOG("fwake", "GLKGfx: A4REF #17 rc R=%llu M=%llu B=%llu", rcR, rcM, rcB);
        GLKKLOG("fwake", "GLKGfx: A4INIT CSInit=%u GuCInit=%u RingInit=%u GuCLoadBin=%u",
                gA4CsInitCalls, gA4GuCInitCalls, gA4RingInitCalls, gA4GuCLoadCalls);
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgForceWakeMT);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;

    // Tahap A10b: pelihara status forcewake. en=1 = GT dibangunkan, en=0 = lepas.
    // Sampel register ring hanya diambil kalau hold > 0, yaitu saat GT terjaga.
    if (a2) { if (gA10bFwHold < 64) ++gA10bFwHold; }
    else    { if (gA10bFwHold > 0)  --gA10bFwHold; }
    glkA10bRingSnap(a1);

    // Tahap A4: kalau #17 KEMBALI, cetak POST + ACK sesudahnya. Kalau baris ini
    // TIDAK muncul di log, berarti #17 benar-benar macet di dalam orig (MT).
    // Kalau muncul dengan ack=0x2, MT sukses dan hang terjadi setelah #17.
    if (fwCallCount == 17 && !gA4Post17Done) {
        gA4Post17Done = true;
        uint64_t base = gMmioBase;
        if (base < 0xffff000000000000ULL && a1 >= 0xffff000000000000ULL)
            base = *reinterpret_cast<volatile uint64_t *>(a1 + 0x11a8);
        uint32_t ackR = 0, ackM = 0, ackB = 0;
        if (base >= 0xffff000000000000ULL) {
            ackR = *reinterpret_cast<volatile uint32_t *>(base + 0xD84);
            ackM = *reinterpret_cast<volatile uint32_t *>(base + 0xD88);
            ackB = *reinterpret_cast<volatile uint32_t *>(base + 0x130044);
        }
        GLKKLOG("fwake", "GLKGfx: A4POST #17 RETURNED ret=0x%llx ack R=0x%x M=0x%x B=0x%x",
                ret, ackR, ackM, ackB);
        // Tahap A7: snapshot counter A6 TANPA syarat -glkdump. Baris ini dicetak
        // di #17 (~36.8 s) sehingga pasti tertangkap unified log. Kalau semua nol,
        // 12 hook A6 memang tidak pernah dipanggil sebelum #17. Kalau ada yang >0,
        // hook jalan tetapi log individual-nya ter-gate gAccelSeenNs/-glkdump.
        GLKKLOG("fwake", "GLKGfx: A6BOOTSUM glkdump=%d glknofw=%d preemptoff=%d thr=%u att=%u alive=%u ticks=%u rinit=%u rctl=%u rregs=%u rgpuva=%u rtail=%u wd=%u ws=%u cs=%u slp=%u dq=%u prep=%u sub=%u",
                glkRingTimer ? 1 : 0, glkSkipFirmware ? 1 : 0, glkPreemptOff ? 1 : 0,
                gDumpThread ? 1 : 0, gDumpThreadAttempts, gThreadAlive, gThreadTicks,
                gA6RingInitBase, gA6InitRingControl, gA6InitRingRegisters, gA6InitRingGpuVA,
                gA6UpdateRingTail, gA6WriteDWord, gA6WriteStamp, gA6CommitStamp,
                gA6SleepForStamp, gA6DequeueExecList, gA6PrepareExecList, gA6SubmitExecList);
        // Tahap A9b: baris os_log tepat SETELAH kprintf terakhir. Kalau ini
        // muncul, thread init kembali dari kprintf (bukan macet di console lock).
        SYSLOG("fwake", "GLKGfx: A9B POSTSUM thr=%u att=%u alive=%u ticks=%u rinit=%u dq=%u sub=%u",
               gDumpThread ? 1 : 0, gDumpThreadAttempts, gThreadAlive, gThreadTicks,
               gA6RingInitBase, gA6DequeueExecList, gA6SubmitExecList);
    }

    // Tahap M: catat waktu + cache base MMIO sekali. Timer IOTimerEventSource
    // membaca gAccelThis sendiri; tidak ada penjadwalan dari konteks driver.
    if (a1 >= 0xffff000000000000ULL) {
        if (!gAccelThis) {
            gAccelThis = a1;
            gAccelSeenNs = glkNowNs();
        }
        if (!gMmioBase) {
            uint64_t b = *reinterpret_cast<volatile uint64_t *>(a1 + 0x11a8);
            if (b >= 0xffff000000000000ULL)
                gMmioBase = b;
        }
        // Tahap A: thread dump sudah dibuat lebih awal di processKext. Ini hanya
        // jaring pengaman kalau pembuatan awal gagal (mis. -glkdump baru aktif).
        glkStartDumpThreadIfNeeded(a1);
    }

    if (wantLog) {
        if (inSkl)
            GLKKLOG("hook", "GLKGfx: [#%u] ForceWakeMT #%u this=0x%llx en=%llu mask1=0x%llx mask2=0x%llx ra=0x%llx off=0x%llx -> 0x%llx",
                   nextSeq(), fwCallCount, a1, a2, a3, a4, ra, off, ret);
        else
            GLKKLOG("hook", "GLKGfx: [#%u] ForceWakeMT #%u this=0x%llx en=%llu mask1=0x%llx mask2=0x%llx ra=0x%llx off=NA -> 0x%llx",
                   nextSeq(), fwCallCount, a1, a2, a3, a4, ra, ret);
    }

    // Tahap H: probe ACK via DIRECT MMIO, TANPA SafeRead32/forcewake.
    // Boot 12/02: probe lama cetak header lalu MATI karena thread macet di dalam
    // rd() = SafeReadRegister32, yang memanggil forcewake lagi (rekursi).
    // Solusi: [this+0x11a8] adalah base MMIO (terkonfirmasi disassembly 0x14c74:
    // mov rax,[rbx+0x11a8] lalu baca [rax+0xd84]). Kita baca langsung dari sana.
    // Catatan: ret bukan bool (pointer di RAX); ACK 0xD84/0xD88/0x130044 = 0xa
    // = request low bits -> forcewake BERHASIL. Lihat laporan Tahap H.
    if (glkFwProbe && !fwProbeBusy && fwCallCount <= 10) {
        ++fwFailCount;
        {
            fwProbeBusy = true;
            uint64_t base = 0;
            if (a1)
                base = *reinterpret_cast<volatile uint64_t *>(a1 + 0x11a8);
            GLKKLOG("fwake", "GLKGfx: [#%u] probe #%u this=0x%llx en=%llu mask1=0x%llx mask2=0x%llx ret=0x%llx mmio=0x%llx",
                   nextSeq(), fwFailCount, a1, a2, a3, a4, ret, base);
            // Hanya deref kalau base menyerupai pointer kernel (0xffff....).
            if (base >= 0xffff000000000000ULL) {
                // Tahap O: 8 -> 3 register. Cukup request render, ACK render,
                // ACK blitter. 8 reg x 10 probe = 90 baris memenuhi buffer
                // kprintf dan menggeser semua baris init/bisect keluar log.
                static const uint32_t regs[] = {
                    0xA278,   // request render (ditulis driver)
                    0xD84,    // ACK render versi Apple
                    0x130044  // ACK blitter versi Apple
                };
                for (size_t i = 0; i < arrsize(regs); ++i) {
                    uint32_t v = *reinterpret_cast<volatile uint32_t *>(base + regs[i]);
                    GLKKLOG("fwake", "GLKGfx:   reg[0x%x] = 0x%x", regs[i], v);
                }
            } else {
                GLKKLOG("fwake", "GLKGfx:   mmio base tidak valid, skip dump");
            }
            fwProbeBusy = false;
        }
    }

    // Tahap J: deteksi hang, trigger LEBIH CEPAT dari Tahap I.
    //   Boot 12/02 (Tahap I) dump 1000x tidak ketangkap: foto berhenti di
    //   "busy timeout IGPU" sebelum loop reset selesai 1000 iterasi.
    // Tiga trigger, semuanya dump SEKALI (ringDumped), yang pertama menang:
    //   1) release en=0 dengan pola reset yang TERBUKTI dari boot hang
    //      sebelumnya (mask1=0x7, mask2=0x2) -> dump di release pertama.
    //   2) 50x release identik berturut-turut (turun dari 1000).
    //   3) total panggilan ForceWakeMT >= 10000 (kalau argumen berubah-ubah).
    if (a2 == 0) {
        bool resetSig = (a3 == 0x7 && a4 == 0x2);
        if (a3 == fwLastM1 && a4 == fwLastM2) {
            ++fwSameCount;
        } else {
            fwSameCount = 1; fwLastM1 = a3; fwLastM2 = a4;
        }
        if (!ringDumped && resetSig) {
            ringDumped = true;
            dumpRingOnce(a1, "reset-signature en=0 m1=0x7 m2=0x2");
        } else if (!ringDumped && fwSameCount >= 50) {
            ringDumped = true;
            dumpRingOnce(a1, "identical-release >=50");
        }
    }
    if (!ringDumped && fwCallCount >= 10000) {
        ringDumped = true;
        dumpRingOnce(a1, "total ForceWakeMT >=10000");
    }

    // Tahap O: dump MMIO #10 DIHAPUS. Di Tahap N dump ini selalu jatuh tepat
    // sebelum kernel mati; 14 read langsung saat forcewake baru dilepas bisa
    // ikut memicu wedge. Cukup satu marker, buffer kprintf jadi lega.
    if (!gPass10Logged && fwCallCount >= 10) {
        gPass10Logged = true;
        GLKKLOG("ring", "GLKGfx: PASS ForceWakeMT #10 (dump MMIO #10 dihapus, Tahap O)");
    }

    return ret;
}

// ------------------------------------------------------------
// Tahap A: IntelAccelerator::SafeForceWake(bool enable, uint32_t mask)
// Pembungkus refcount. Fakta dari disassembly:
//   [this+0x11F0] refcount, [this+0x11F4] / [this+0x11F8] domain counters.
//   SafeForceWakeMultithreaded hanya dipanggil pada transisi 0->1 / 1->0.
// Wrapper ini TIDAK mengubah argumen maupun nilai balik. Yang direkam hanya:
//   en, mask, refcount pra-panggilan, RA0 (alamat kembali di pemanggil LUAR),
//   dan RA0 - gSklBase. Hanya 32 panggilan pertama + setiap transisi (0->1/1->0)
//   yang dicetak, karena hanya transisi yang memanggil Multithreaded.
// Dengan begitu call site yang memicu Multithreaded #17 bisa dicari di binary.
// ------------------------------------------------------------
uint64_t GLKGfx::wrapSafeForceWake(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6) {
    ++sfwCallCount;

    uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    bool inSkl = (gSklBase != 0) && (ra >= gSklBase) && (ra < gSklEnd);
    uint64_t off = inSkl ? (ra - gSklBase) : 0;

    // Tahap A9: simpan caller NYATA; dibaca wrapForceWakeMT (dipanggil dari
    // dalam orig di bawah) untuk FWTRACE.
    gSfwOff = off;
    gSfwOffValid = inSkl ? 1 : 0;

    // Baca refcount SEBELUM fungsi asli. Hanya panggilan transisi 0->1 / 1->0
    // yang memanggil Multithreaded, jadi panggilan itulah yang wajib tercatat
    // walau total panggilan besar. 32 panggilan pertama tetap dicatat semua
    // untuk melihat pola nesting. Ini hanya read memori, bukan MMIO.
    uint32_t preRef = 0;
    bool haveRef = (a1 >= 0xffff000000000000ULL);
    if (haveRef)
        preRef = *reinterpret_cast<volatile uint32_t *>(a1 + 0x11F0);
    bool transition = haveRef &&
        ((a2 != 0 && preRef == 0) || (a2 == 0 && preRef == 1));
    // Heartbeat tiap 64 panggilan: jaring pengaman kalau asumsi offset refcount
    // ternyata salah, supaya pola panggilan tetap terlihat.
    bool want = (sfwCallCount <= 32) || transition || (sfwCallCount % 64 == 0);

    if (want && sfwCallCount <= kSfwLogCap) {
        if (inSkl)
            GLKKLOG("outer", "GLKGfx: SFW[#%u] en=%llu m=0x%llx ref=%u ra=0x%llx off=0x%llx el=%llu",
                    sfwCallCount, a2, a3, preRef, ra, off, (unsigned long long)glkElapsedMs());
        else
            GLKKLOG("outer", "GLKGfx: SFW[#%u] en=%llu m=0x%llx ref=%u ra=0x%llx off=NA el=%llu",
                    sfwCallCount, a2, a3, preRef, ra, (unsigned long long)glkElapsedMs());
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeForceWake);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;

    // RET hanya untuk enable (en!=0), dibatasi 64 baris. Kalau ENTER tercetak
    // tetapi RET tidak, fungsi itu (atau Multithreaded di dalamnya) yang macet.
    if (a2 != 0 && sfwRetCount < 64) {
        ++sfwRetCount;
        GLKKLOG("outer", "GLKGfx: SFW[#%u] RET=0x%llx", sfwCallCount, ret);
    }
    return ret;
}

// Tahap A2: helper offset binary untuk ketiga pembungkus lain.
static inline bool glkSfwOffset(uint64_t ra, uint64_t *off) {
    if (gSklBase != 0 && ra >= gSklBase && ra < gSklEnd) {
        *off = ra - gSklBase;
        return true;
    }
    return false;
}

// ------------------------------------------------------------
// Tahap A2: tiga jalur lain yang bisa memicu Multithreaded.
// Semua pass-through murni; hanya mencatat ENTER (sebelum orig) + RET.
// ENTER yang tidak diikuti RET = fungsi itu (dan Multithreaded di dalamnya)
// yang macet. Urutan argumen:
//   Secure    : (this, bool enable, uint32_t mask, IGHwCsType type)
//   Interrupt : (this, bool enable, uint32_t mask)
//   Bool      : (this, bool enable) -> mask selalu 7 (tail-jmp ke Ebj)
// ------------------------------------------------------------
uint64_t GLKGfx::wrapSafeForceWakeSecure(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5, uint64_t a6) {
    ++sfwSecureCount;
    uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    uint64_t off = 0;
    bool inSkl = glkSfwOffset(ra, &off);
    bool want = (sfwSecureCount <= 32) || (sfwSecureCount % 64 == 0);
    if (want && sfwSecureCount <= kSfwOtherCap) {
        if (inSkl)
            GLKKLOG("outer", "GLKGfx: SFWS[#%u] en=%llu m=0x%llx type=0x%llx ra=0x%llx off=0x%llx el=%llu",
                    sfwSecureCount, a2, a3, a4, ra, off, (unsigned long long)glkElapsedMs());
        else
            GLKKLOG("outer", "GLKGfx: SFWS[#%u] en=%llu m=0x%llx type=0x%llx ra=0x%llx off=NA el=%llu",
                    sfwSecureCount, a2, a3, a4, ra, (unsigned long long)glkElapsedMs());
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeForceWakeSecure);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;

    if (a2 != 0 && sfwSecureRetCount < 32) {
        ++sfwSecureRetCount;
        GLKKLOG("outer", "GLKGfx: SFWS[#%u] RET=0x%llx", sfwSecureCount, ret);
    }
    return ret;
}

uint64_t GLKGfx::wrapSafeForceWakeInterrupt(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                            uint64_t a5, uint64_t a6) {
    ++sfwIntCount;
    uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    uint64_t off = 0;
    bool inSkl = glkSfwOffset(ra, &off);
    bool want = (sfwIntCount <= 32) || (sfwIntCount % 64 == 0);
    if (want && sfwIntCount <= kSfwOtherCap) {
        if (inSkl)
            GLKKLOG("outer", "GLKGfx: SFWI[#%u] en=%llu m=0x%llx ra=0x%llx off=0x%llx el=%llu",
                    sfwIntCount, a2, a3, ra, off, (unsigned long long)glkElapsedMs());
        else
            GLKKLOG("outer", "GLKGfx: SFWI[#%u] en=%llu m=0x%llx ra=0x%llx off=NA el=%llu",
                    sfwIntCount, a2, a3, ra, (unsigned long long)glkElapsedMs());
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeForceWakeInterrupt);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;

    if (a2 != 0 && sfwIntRetCount < 32) {
        ++sfwIntRetCount;
        GLKKLOG("outer", "GLKGfx: SFWI[#%u] RET=0x%llx", sfwIntCount, ret);
    }
    return ret;
}

uint64_t GLKGfx::wrapSafeForceWakeBool(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6) {
    ++sfwBoolCount;
    uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    uint64_t off = 0;
    bool inSkl = glkSfwOffset(ra, &off);
    bool want = (sfwBoolCount <= 32) || (sfwBoolCount % 64 == 0);
    if (want && sfwBoolCount <= kSfwOtherCap) {
        if (inSkl)
            GLKKLOG("outer", "GLKGfx: SFWB[#%u] en=%llu m=0x7(fixed) ra=0x%llx off=0x%llx el=%llu",
                    sfwBoolCount, a2, ra, off, (unsigned long long)glkElapsedMs());
        else
            GLKKLOG("outer", "GLKGfx: SFWB[#%u] en=%llu m=0x7(fixed) ra=0x%llx off=NA el=%llu",
                    sfwBoolCount, a2, ra, (unsigned long long)glkElapsedMs());
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(orgSafeForceWakeBool);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;

    if (a2 != 0 && sfwBoolRetCount < 32) {
        ++sfwBoolRetCount;
        GLKKLOG("outer", "GLKGfx: SFWB[#%u] RET=0x%llx", sfwBoolCount, ret);
    }
    return ret;
}

// ------------------------------------------------------------
// Tahap A5: observer jalur submit/eksekusi (stub no-op) + ring-enable.
// Stub dtHook* disasm (0x3e5de-0x3e632): 55 48 89 e5 5d c3 =
//   push rbp; mov rbp,rsp; pop rbp; ret  -> benar-benar no-op.
// Wrapper mencatat lalu memanggil trampoline Lilu (salinan 5 byte prolog stub
// + lompat ke byte ret) dan mengembalikan nilainya, sesuai pola wrapper lain.
// Trampoline stub tidak membaca argumen sama sekali, jadi aman walau stub
// 7-argumen (arg ke-7 di stack) dipanggil lewat wrapper 6-argumen.
// ------------------------------------------------------------
static void a5Log(const char *tag, uint32_t n, uint64_t a1, uint64_t a2,
                  uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    // Tahap A9: heartbeat + penanda enter (dipanggil di setiap wrapper A5).
    glkMarkEnter(tag);
    glkStatus(tag);
    if (!glkRingTimer || !gAccelSeenNs) return;
    if (n > kA5PerFnCap || gA5LogTotal >= kA5LogTotalCap) return;
    ++gA5LogTotal;
    GLKKLOG("a5", "GLKGfx: A5 %s #%u a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx a5=0x%llx a6=0x%llx el=%llu ms",
            tag, n, a1, a2, a3, a4, a5, a6, (unsigned long long)glkElapsedMs());
}

// Tahap A5: panggil trampoline asli (pola wrapper standar). Untuk stub dtHook*
// trampoline = salinan prolog no-op + lompat ke byte ret, jadi tidak membaca
// argumen dan tidak mungkin rekursi ke wrapper.
static uint64_t a5CallOrg(mach_vm_address_t org, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(org);
    return orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
}

uint64_t GLKGfx::wrapDtSubmitToRing(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6) {
    ++gA5SubToRing;
    a5Log("SUBRING", gA5SubToRing, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtSubmitToRing, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtSubmitBatch(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6) {
    ++gA5SubBatch;
    a5Log("SUBBATCH", gA5SubBatch, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtSubmitBatch, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtWriteStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6) {
    ++gA5WriteStamp;
    a5Log("WRITESTAMP", gA5WriteStamp, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtWriteStamp, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtBeginExec(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6) {
    ++gA5BeginExec;
    a5Log("BEGINEXEC", gA5BeginExec, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtBeginExec, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtEndExec(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                               uint64_t a5, uint64_t a6) {
    ++gA5EndExec;
    a5Log("ENDEXEC", gA5EndExec, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtEndExec, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtComplete(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6) {
    ++gA5Complete;
    a5Log("COMPLETE", gA5Complete, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtComplete, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtPrepQ(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                             uint64_t a5, uint64_t a6) {
    ++gA5PrepQ;
    a5Log("PREPQ", gA5PrepQ, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtPrepQ, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtSubmitQ(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                               uint64_t a5, uint64_t a6) {
    ++gA5SubmitQ;
    a5Log("SUBMITQ", gA5SubmitQ, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtSubmitQ, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtSwCtxCreate(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6) {
    ++gA5SwCtxCreate;
    a5Log("SWCTXCREATE", gA5SwCtxCreate, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtSwCtxCreate, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapDtSwCtxDestroy(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6) {
    ++gA5SwCtxDestroy;
    a5Log("SWCTXDESTROY", gA5SwCtxDestroy, a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgDtSwCtxDestroy, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapLogRingSetEnabled(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6) {
    if (a2 != 0) ++gA5RingEn; else ++gA5RingDis;
    a5Log(a2 ? "RING-EN" : "RING-DIS", a2 ? gA5RingEn : gA5RingDis,
          a1, a2, a3, a4, a5, a6);
    return a5CallOrg(orgLogRingSetEnabled, a1, a2, a3, a4, a5, a6);
}

// ------------------------------------------------------------
// Tahap A6: observer jalur init/submit/wait NYATA.
// Semua wrapper pass-through: panggil trampoline, kembalikan nilai asli.
// Tidak ada argumen/return yang diubah. Log dibatasi per-fungsi + total.
// ------------------------------------------------------------
static inline bool a6Wanted(uint32_t n, uint32_t cap) {
    return glkRingTimer && gAccelSeenNs && n <= cap && gA6LogTotal < kA6LogTotalCap;
}

// Baca stamp GPU dari memori ring: [ring+0x30] + ([ring+0x38] << 6), dengan
// hitungan completed di byte [ring+0x40]. Layout ini FAKTA dari disassembly
// sleepForStamp (0x291ca..) dan notifyComplete (0x330da..0x330f7).
// Guard alamat kernel supaya wrapper tidak fault kalau pointer belum valid.
struct A6StampInfo {
    uint64_t base;
    uint32_t idx;
    uint32_t cmpl;
    uint32_t cur;
    bool     ok;
};

static void a6StampInfo(uint64_t ring, A6StampInfo &s) {
    s.base = 0; s.idx = 0xffffffffu; s.cmpl = 0xffffffffu;
    s.cur  = 0xffffffffu; s.ok = false;
    if (ring < 0xffff000000000000ULL) return;
    uint64_t base = *reinterpret_cast<volatile uint64_t *>(ring + 0x30);
    uint32_t idx  = *reinterpret_cast<volatile uint32_t *>(ring + 0x38);
    s.base = base;
    s.idx  = idx;
    s.cmpl = *reinterpret_cast<volatile uint8_t *>(ring + 0x40);
    if (base < 0xffff000000000000ULL) return;
    s.cur = *reinterpret_cast<volatile uint32_t *>(base + (static_cast<uint64_t>(idx) << 6));
    s.ok  = true;
}

// ENTER/LEAVE + nilai balik. LEAVE yang tidak pernah muncul = fungsi macet.
static uint64_t runA6(const char *name, uint32_t *counter, uint32_t cap,
                      mach_vm_address_t org,
                      uint64_t a1, uint64_t a2, uint64_t a3,
                      uint64_t a4, uint64_t a5, uint64_t a6) {
    ++(*counter);
    uint32_t n = *counter;
    // Tahap A9: heartbeat (maks 1x/3 dtk) + penanda enter/leave.
    glkMarkEnter(name);
    glkStatus(name);
    // Tahap A7: first-hit TANPA syarat -glkdump/gAccelSeenNs. Kalau hook benar-
    // benar dipanggil, minimal satu baris ini muncul (walau nanti ter-evict,
    // A6BOOTSUM di #17 tetap menyimpan angkanya).
    if (n == 1)
        GLKKLOG("a6", "GLKGfx: A6 %s FIRST a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx el=%llu ms",
                name, a1, a2, a3, a4, (unsigned long long)glkElapsedMs());
    bool want = a6Wanted(n, cap);
    if (want) {
        ++gA6LogTotal;
        GLKKLOG("a6", "GLKGfx: A6 %s ENTER #%u a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx el=%llu ms",
                name, n, a1, a2, a3, a4, (unsigned long long)glkElapsedMs());
    }
    uint64_t ret = a5CallOrg(org, a1, a2, a3, a4, a5, a6);
    glkMarkLeave(name);
    if (want)
        GLKKLOG("a6", "GLKGfx: A6 %s LEAVE #%u ret=0x%llx el=%llu ms",
                name, n, ret, (unsigned long long)glkElapsedMs());
    return ret;
}

uint64_t GLKGfx::wrapA6RingInitBase(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                    uint64_t a5, uint64_t a6) {
    return runA6("RINGINIT", &gA6RingInitBase, kA6PerFnCap, orgA6RingInitBase,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6InitRingControl(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6) {
    return runA6("RINGCTL", &gA6InitRingControl, kA6PerFnCap, orgA6InitRingControl,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6InitRingRegisters(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5, uint64_t a6) {
    return runA6("RINGREGS", &gA6InitRingRegisters, kA6PerFnCap, orgA6InitRingRegisters,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6InitRingGpuVA(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6) {
    return runA6("RINGGPUVA", &gA6InitRingGpuVA, kA6PerFnCap, orgA6InitRingGpuVA,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6UpdateRingTail(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6) {
    return runA6("RINGTAIL", &gA6UpdateRingTail, kA6PerFnCap, orgA6UpdateRingTail,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6WriteDWord(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6) {
    return runA6("WRITEDWORD", &gA6WriteDWord, kA6WriteDWordCap, orgA6WriteDWord,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6WriteStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6) {
    return runA6("WRITESTAMP", &gA6WriteStamp, kA6PerFnCap, orgA6WriteStamp,
                 a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapA6CommitStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6) {
    return runA6("COMMITSTAMP", &gA6CommitStamp, kA6PerFnCap, orgA6CommitStamp,
                 a1, a2, a3, a4, a5, a6);
}

// Titik tunggu stamp. a1=IGAccelFIFOChannel*, a2=target stamp, a3=uint32_t* out.
// Catat target + stamp GPU SEBELUM dan SESUDAH panggilan: kalau ret=0xe00002d6
// dan out tetap 0, GPU tidak pernah menulis stamp -> submit tidak sampai GPU.
uint64_t GLKGfx::wrapA6SleepForStamp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5, uint64_t a6) {
    ++gA6SleepForStamp;
    uint32_t n = gA6SleepForStamp;
    // Tahap A7: first-hit TANPA syarat -glkdump/gAccelSeenNs. Ini titik paling
    // menentukan: di boot gagal 06:14 driver menunggu stamp 66x; kalau baris ini
    // tidak muncul, hook-nya memang tidak pernah dipanggil.
    if (n == 1)
        GLKKLOG("a6", "GLKGfx: A6 SLEEP FIRST a1=0x%llx target=%llu a3=0x%llx el=%llu ms",
                a1, (unsigned long long)a2, a3, (unsigned long long)glkElapsedMs());
    // Tahap A8: state execlist tepat saat driver mulai menunggu stamp. Kalau di
    // sini ELST0 valid tetapi returned tetap 0, context memang tidak pernah
    // selesai (bukan masalah stamp).
    if (n == 1)
        glkA8Snapshot("sleep1-pre");
    bool want = a6Wanted(n, kA6PerFnCap);
    uint64_t ring = 0;
    if (a1 >= 0xffff000000000000ULL)
        ring = *reinterpret_cast<volatile uint64_t *>(a1 + 0x130);
    if (want) {
        ++gA6LogTotal;
        A6StampInfo si; a6StampInfo(ring, si);
        GLKKLOG("a6", "GLKGfx: A6 SLEEP-ENTER #%u chan=0x%llx ring=0x%llx target=%llu cur=0x%x base=0x%llx idx=%u cmpl=%u el=%llu ms",
                n, a1, ring, a2, si.cur, si.base, si.idx, si.cmpl,
                (unsigned long long)glkElapsedMs());
    }
    uint64_t ret = a5CallOrg(orgA6SleepForStamp, a1, a2, a3, a4, a5, a6);
    if (want) {
        uint32_t out = 0xffffffffu;
        if (a3 >= 0xffff000000000000ULL)
            out = *reinterpret_cast<volatile uint32_t *>(a3);
        A6StampInfo si; a6StampInfo(ring, si);
        GLKKLOG("a6", "GLKGfx: A6 SLEEP-LEAVE #%u ret=0x%llx out=0x%x cur=0x%x idx=%u cmpl=%u el=%llu ms",
                n, ret, out, si.cur, si.idx, si.cmpl,
                (unsigned long long)glkElapsedMs());
    }
    return ret;
}

// Tahap A8: DEQUEUEEL juga custom. A6BOOTSUM boot gagal menunjukkan dq=129585,
// artinya driver memanggil dequeueExecList ratusan ribu kali (loop menunggu
// context selesai). Snapshot di beberapa titik (bukan tiap panggilan, supaya
// tidak membanjiri kprintf) menunjukkan apakah ELST/RING_HEAD bergerak.
uint64_t GLKGfx::wrapA6DequeueExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6) {
    ++gA6DequeueExecList;
    uint32_t n = gA6DequeueExecList;
    // Tahap A9: heartbeat + penanda enter/leave (jalur paling panas).
    glkMarkEnter("DQ");
    glkStatus("DQ");
    const char *tag = nullptr;
    if      (n == 1)      tag = "deq1";
    else if (n == 2)      tag = "deq2";
    else if (n == 10)     tag = "deq10";
    else if (n == 100)    tag = "deq100";
    else if (n == 1000)   tag = "deq1k";
    else if (n == 10000)  tag = "deq10k";
    else if (n == 100000) tag = "deq100k";
    if (tag) {
        GLKKLOG("a6", "GLKGfx: A6 DQ #%u a1=0x%llx el=%llu ms",
                n, a1, (unsigned long long)glkElapsedMs());
        glkA8Snapshot(tag);
    }
    uint64_t ret = a5CallOrg(orgA6DequeueExecList, a1, a2, a3, a4, a5, a6);
    glkMarkLeave("DQ");
    if (tag)
        GLKKLOG("a6", "GLKGfx: A6 DQ #%u ret=0x%llx el=%llu ms",
                n, ret, (unsigned long long)glkElapsedMs());
    return ret;
}

uint64_t GLKGfx::wrapA6PrepareExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5, uint64_t a6) {
    return runA6("PREPAREEL", &gA6PrepareExecList, kA6PerFnCap, orgA6PrepareExecList,
                 a1, a2, a3, a4, a5, a6);
}

// Tahap A8: SUBMITEL dibuat custom (bukan runA6) supaya bisa mengambil snapshot
// execlist tepat SEBELUM/SESUDAH submit. Ini state LIVE (sebelum hang), jadi
// bisa dibandingkan dengan HANG DUMP yang sudah post-reset.
uint64_t GLKGfx::wrapA6SubmitExecList(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6) {
    ++gA6SubmitExecList;
    uint32_t n = gA6SubmitExecList;
    if (n <= 2) {
        GLKKLOG("a6", "GLKGfx: A6 SUBMIT FIRST#%u a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx a5=0x%llx a6=0x%llx el=%llu ms",
                n, a1, a2, a3, a4, a5, a6, (unsigned long long)glkElapsedMs());
        glkA8Snapshot(n == 1 ? "submit1-pre" : "submit2-pre");
    }
    uint64_t ret = a5CallOrg(orgA6SubmitExecList, a1, a2, a3, a4, a5, a6);
    if (n <= 2) {
        GLKKLOG("a6", "GLKGfx: A6 SUBMIT LEAVE#%u ret=0x%llx el=%llu ms",
                n, ret, (unsigned long long)glkElapsedMs());
        glkA8Snapshot(n == 1 ? "submit1-post" : "submit2-post");
    }
    return ret;
}

// Tahap D: guard NULL.
// Backtrace panic: verifyThrottling -> getLastContextRunTimeNS dengan this == NULL.
// [scheduler+0xca0] adalah SATU pointer command streamer (tidak diindeks per engine),
// jadi arti sebenarnya: scheduler menerima interrupt sebelum streamer ter-bind.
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

// ------------------------------------------------------------
// Tahap F: bisect. Setiap fungsi punya penghitung sendiri (4 panggilan
// pertama, lalu tiap 2000). Kalau memakai penghitung global, ENTER dari
// fungsi yang macet bisa tidak pernah tercetak karena kuota sudah habis
// oleh panggilan sebelumnya — justru informasi yang kita cari hilang.
// ------------------------------------------------------------
struct HookStat { const char *name; uint32_t count; uint64_t lastRet; };
static HookStat hookStats[24];
static uint32_t hookStatCount = 0;

static bool hookWanted(const char *name) {
    for (uint32_t i = 0; i < hookStatCount; ++i) {
        if (hookStats[i].name == name) {
            ++hookStats[i].count;
            return hookStats[i].count <= 6;
        }
    }
    if (hookStatCount >= arrsize(hookStats)) return false;
    hookStats[hookStatCount].name    = name;
    hookStats[hookStatCount].count   = 1;
    hookStats[hookStatCount].lastRet = 0;
    ++hookStatCount;
    return true;
}

// Tahap N: simpan nilai balik terakhir tiap hook. Dicetak oleh thread dump
// supaya hasil init driver tetap terlihat walau log awal sudah ter-evict.
static void hookSetRet(const char *name, uint64_t ret) {
    for (uint32_t i = 0; i < hookStatCount; ++i)
        if (hookStats[i].name == name) { hookStats[i].lastRet = ret; return; }
}

static void dumpHookCache() {
    GLKKLOG("ring", "GLKGfx: --- hook cache (%u fungsi) ---", hookStatCount);
    for (uint32_t i = 0; i < hookStatCount; ++i) {
        GLKKLOG("ring", "GLKGfx:   %s count=%u lastRet=0x%llx",
               hookStats[i].name, hookStats[i].count,
               (unsigned long long)hookStats[i].lastRet);
    }
}

// Pass-through murni + ENTER/LEAVE. LEAVE yang tidak pernah muncul berarti
// fungsi itu (atau salah satu turunannya) tidak kembali.
static uint64_t runBisect(const char *name, mach_vm_address_t tramp,
                          uint64_t a1, uint64_t a2, uint64_t a3,
                          uint64_t a4, uint64_t a5, uint64_t a6) {
    bool want = hookWanted(name);
    uint32_t s = 0;
    if (want) {
        s = nextSeq();
        GLKKLOG("bisect", "GLKGfx: [#%u] ENTER %s a1=0x%llx a2=0x%llx a3=0x%llx", s, name, a1, a2, a3);
    }

    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn orig = reinterpret_cast<Fn>(tramp);
    uint64_t ret = orig ? orig(a1, a2, a3, a4, a5, a6) : 0;
    hookSetRet(name, ret);

    if (want)
        GLKKLOG("bisect", "GLKGfx: [#%u] LEAVE %s ret=0x%llx", s, name, ret);
    return ret;
}

uint64_t GLKGfx::wrapCSBaseInit(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5, uint64_t a6) {
    return runBisect("CmdStreamerInit", orgCSBaseInit, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapHwStatusPage(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6) {
    return runBisect("HwStatusPage", orgHwStatusPage, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapSharedBufVA(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                 uint64_t a5, uint64_t a6) {
    return runBisect("SharedBufVA", orgSharedBufVA, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapSpinLock(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                              uint64_t a5, uint64_t a6) {
    return runBisect("SpinLock::withOptions", orgSpinLock, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapStatsTracker(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, uint64_t a6) {
    return runBisect("StatsTracker", orgStatsTracker, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapIrqBridge(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                               uint64_t a5, uint64_t a6) {
    return runBisect("IrqBridge", orgIrqBridge, a1, a2, a3, a4, a5, a6);
}

uint64_t GLKGfx::wrapPeriodicTimer(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                   uint64_t a5, uint64_t a6) {
    return runBisect("PeriodicTimer", orgPeriodicTimer, a1, a2, a3, a4, a5, a6);
}

// Tahap I: dump register saat hang. Baca DIRECT MMIO [this+0x11a8]+offset, tanpa
// SafeRead32/forcewake (lihat Tahap H). Urutan: offset paling aman dulu, yang
// jauh/berisiko terakhir, supaya kalau ada yang fault nilai sebelumnya tercetak.
//
// Sumber offset (jangan ditebak) — Diverifikasi dari Linux v5.15
// drivers/gpu/drm/i915/i915_reg.h:
//   Ring RCS0 base = 0x2000 (RENDER_RING_BASE, baris 2510; PRB0_BASE=0x2030-0x30):
//     RING_TAIL=+0x30 (L2528), RING_HEAD=+0x34 (L2529), RING_START=+0x38 (L2530),
//     RING_CTL=+0x3c (L2531), RING_ACTHD=+0x74 (L2614), RING_MI_MODE=+0x9c (L2715),
//     RING_MODE_GEN7(GFX_MODE)=+0x29c (L2857)
//     -> 0x2030/0x2034/0x2038/0x203c/0x2074/0x209c/0x229c
//   RING_IPEHR=+0x68 (L2701), RING_INSTDONE=+0x6c (L2710)  [sekarang FAKTA]
//   GEN6_GT_THREAD_STATUS_REG = 0x13805C (L4104)  [sekarang FAKTA]
//   CATATAN KOREKSI: 0x2050 BUKAN GT_THREAD_STATUS. Di i915_reg.h 0x2050 adalah
//     GEN6_RC_SLEEP_PSMI_CONTROL (L3069). Label lama salah; sekarang dibaca dengan
//     nama yang benar.
//   Forcewake (Tahap H, terverifikasi di hardware): ACK 0xD84/0xD88/0x130044,
//     request 0xA278
static void dumpRingOnce(uint64_t thisPtr, const char *reason) {
    // Tahap M: header dicetak SEBELUM menyentuh pointer apa pun. Kalau dump
    // dipanggil dari timer, thisPtr bisa saja sudah tidak valid; jangan sampai
    // deref membuat panic sebelum satu baris pun tercetak.
    GLKKLOG("ring", "GLKGfx: ===== HANG DUMP reason=%s this=0x%llx =====",
           reason ? reason : "?", thisPtr);

    uint64_t base = gMmioBase;
    if (base < 0xffff000000000000ULL && thisPtr >= 0xffff000000000000ULL)
        base = *reinterpret_cast<volatile uint64_t *>(thisPtr + 0x11a8);

    GLKKLOG("ring", "GLKGfx:   mmio=0x%llx", base);
    // Tahap A5: ringkasan jalur submit/eksekusi. Ini yang menjawab apakah GPU
    // pernah mulai/selesai eksekusi, walau baris A5 individual ter-evict.
    GLKKLOG("ring", "GLKGfx:   A5CNT sub=%u bb=%u ws=%u beg=%u end=%u cmp=%u prep=%u qkmd=%u swc=%u swd=%u ringen=%u ringdis=%u",
            gA5SubToRing, gA5SubBatch, gA5WriteStamp, gA5BeginExec, gA5EndExec,
            gA5Complete, gA5PrepQ, gA5SubmitQ, gA5SwCtxCreate, gA5SwCtxDestroy,
            gA5RingEn, gA5RingDis);
    // Tahap A6: ringkasan jalur nyata. Kalau sleepForStamp > 0 tetapi
    // submitExecList == 0, GPU tidak pernah menerima exec list -> tunggu stamp
    // pasti timeout. Kalau keduanya > 0, submit sampai tapi stamp tetap 0.
    GLKKLOG("ring", "GLKGfx:   A6CNT rinit=%u rctl=%u rregs=%u rgpuva=%u rtail=%u wd=%u ws=%u cs=%u slp=%u dq=%u prep=%u sub=%u",
            gA6RingInitBase, gA6InitRingControl, gA6InitRingRegisters, gA6InitRingGpuVA,
            gA6UpdateRingTail, gA6WriteDWord, gA6WriteStamp, gA6CommitStamp,
            gA6SleepForStamp, gA6DequeueExecList, gA6PrepareExecList, gA6SubmitExecList);
    // Tahap A8: bukti flag boot yang mempengaruhi jalur scheduler. Tanpa ini kita
    // tidak bisa membedakan "preemption bukan penyebab" dari "flag tidak kebaca".
    GLKKLOG("ring", "GLKGfx:   bootargs glkdump=%d glknofw=%d preemptoff=%d",
            glkRingTimer ? 1 : 0, glkSkipFirmware ? 1 : 0, glkPreemptOff ? 1 : 0);
    if (base < 0xffff000000000000ULL) {
        GLKKLOG("ring", "GLKGfx:   mmio base tidak valid, dump dibatalkan");
        return;
    }
    struct R { const char *name; uint32_t off; };
    static const R regs[] = {
        { "RING_TAIL    (0x2030)",               0x2030 },
        { "RING_HEAD    (0x2034)",               0x2034 },
        { "RING_START   (0x2038)",               0x2038 },
        { "RING_CTL     (0x203C)",               0x203C },
        { "RING_ACTHD   (0x2074)",               0x2074 },
        { "RING_MI_MODE (0x209C)",               0x209C },
        { "RING_IPEHR   (0x2068)",               0x2068 },
        { "RING_INSTDONE(0x206C)",               0x206C },
        { "GT_THREAD_STATUS(0x13805C)",          0x13805C },
        { "RC_SLEEP_PSMI_CONTROL(0x2050)",       0x2050 },
        { "RING_MODE/GFX_MODE(0x229C)",          0x229C },
        // Tahap A8: offset & nama dari laporan Apple sendiri
        // (D:\Kernel_2026-12-06-044454_*.gpuRestart). Semua direct MMIO.
        { "RCS_EXECLIST_STATUS(0x2234)",         0x2234 },
        { "RCS_ELST0(0x2250)",                   0x2250 },
        { "RCS_ELST1(0x2260)",                   0x2260 },
        { "RCS_CCID(0x2180)",                    0x2180 },
        { "BB_STATE(0x2110)",                    0x2110 },
        { "BB_ADDR(0x2140)",                     0x2140 },
        { "BB_ADDR_UDW(0x2168)",                 0x2168 },
        { "BB_PREEMPT_ADDR(0x2148)",             0x2148 },
        { "FAULT_REG(0x4094)",                   0x4094 },
        { "RENDER_CTX_SIZE(0x21A0)",             0x21A0 },
        { "RENDER_CTX_AS_OFFSET(0x21A4)",        0x21A4 },
        { "PDP0_LO(0x2270)",                     0x2270 },
        { "PDP0_HI(0x2274)",                     0x2274 },
        { "PDP1_LO(0x2278)",                     0x2278 },
        { "PDP1_HI(0x227C)",                     0x227C },
        { "PDP2_LO(0x2280)",                     0x2280 },
        { "PDP2_HI(0x2284)",                     0x2284 },
        { "PDP3_LO(0x2288)",                     0x2288 },
        { "PDP3_HI(0x228C)",                     0x228C },
        { "FW_ACK_render(0xD84)",                0xD84  },
        { "FW_ACK_media (0xD88)",                0xD88  },
        { "FW_REQ_render(0xA278)",               0xA278 },
        { "FW_ACK_blitter(0x130044)",            0x130044 },
    };
    for (size_t i = 0; i < arrsize(regs); ++i) {
        uint32_t v = *reinterpret_cast<volatile uint32_t *>(base + regs[i].off);
        GLKKLOG("ring", "GLKGfx:   %s = 0x%x", regs[i].name, v);
    }
    GLKKLOG("ring", "GLKGfx: ===== END HANG DUMP =====");
}

// Tahap A8: snapshot ringkas state execlist/context/batch. Dipanggil dari titik
// LIVE (submitExecList & sleepForStamp pertama), jadi nilainya bukan post-reset.
// Semua offset dari laporan Apple (Kernel_2026-12-06-044454_*.gpuRestart):
//   0x2234 RCS_EXECLIST_STATUS, 0x2250 RCS_ELST0, 0x2260 RCS_ELST1,
//   0x2180 RCS_CCID, 0x2110 BB_STATE, 0x2140 BB_ADDR, 0x2168 BB_ADDR_UDW,
//   0x2148 BB_PREEMPT_ADDR, 0x4094 FAULT_REG, 0x21A0 RENDER_CTX_SIZE,
//   0x21A4 RENDER_CTX_AS_OFFSET, 0x2068 IPEHR, 0x206C INSTDONE_1,
//   0x2030/0x2034/0x2038/0x203C RING_TAIL/HEAD/START/CTL.
// Hanya baca MMIO langsung; tidak menulis, tidak memanggil SafeRead.
static void glkA8Snapshot(const char *tag) {
    uint64_t base = gMmioBase;
    if (base < 0xffff000000000000ULL) {
        GLKKLOG("a8", "GLKGfx: A8 %s mmio=invalid", tag ? tag : "?");
        return;
    }
    const uint32_t status = *reinterpret_cast<volatile uint32_t *>(base + 0x2234);
    const uint32_t elst0  = *reinterpret_cast<volatile uint32_t *>(base + 0x2250);
    const uint32_t elst1  = *reinterpret_cast<volatile uint32_t *>(base + 0x2260);
    const uint32_t ccid   = *reinterpret_cast<volatile uint32_t *>(base + 0x2180);
    const uint32_t bbs    = *reinterpret_cast<volatile uint32_t *>(base + 0x2110);
    const uint32_t bba    = *reinterpret_cast<volatile uint32_t *>(base + 0x2140);
    const uint32_t bbau   = *reinterpret_cast<volatile uint32_t *>(base + 0x2168);
    const uint32_t bbp    = *reinterpret_cast<volatile uint32_t *>(base + 0x2148);
    const uint32_t fault  = *reinterpret_cast<volatile uint32_t *>(base + 0x4094);
    const uint32_t csz    = *reinterpret_cast<volatile uint32_t *>(base + 0x21A0);
    const uint32_t coff   = *reinterpret_cast<volatile uint32_t *>(base + 0x21A4);
    const uint32_t ip     = *reinterpret_cast<volatile uint32_t *>(base + 0x2068);
    const uint32_t inst   = *reinterpret_cast<volatile uint32_t *>(base + 0x206C);
    const uint32_t tail   = *reinterpret_cast<volatile uint32_t *>(base + 0x2030);
    const uint32_t head   = *reinterpret_cast<volatile uint32_t *>(base + 0x2034);
    const uint32_t start  = *reinterpret_cast<volatile uint32_t *>(base + 0x2038);
    const uint32_t ctl    = *reinterpret_cast<volatile uint32_t *>(base + 0x203C);

    GLKKLOG("a8", "GLKGfx: A8 %s elstat=0x%x elst0=0x%x elst1=0x%x ccid=0x%x",
            tag, status, elst0, elst1, ccid);
    GLKKLOG("a8", "GLKGfx: A8 %s bbstate=0x%x bbaddr=0x%x bbau=0x%x bbpre=0x%x fault=0x%x",
            tag, bbs, bba, bbau, bbp, fault);
    GLKKLOG("a8", "GLKGfx: A8 %s ctxsize=0x%x ctxoff=0x%x ipehr=0x%x instdone=0x%x",
            tag, csz, coff, ip, inst);
    GLKKLOG("a8", "GLKGfx: A8 %s ring tail=0x%x head=0x%x start=0x%x ctl=0x%x el=%llu ms",
            tag, tail, head, start, ctl, (unsigned long long)glkElapsedMs());
}

// Tahap E: rate-limited. Sebelumnya logHook/logRet tanpa batas → boot 12/01
// membanjiri console dengan ribuan pasangan HOOK/RET ForceWakeMT sehingga
// trace MMIO justru tidak terlihat sama sekali.
void GLKGfx::logHook(const char *name, uint64_t thisPtr, mach_vm_address_t tramp) {
    ++hookCallCount;
    if (hookLogWanted(hookCallCount))
        GLKKLOG("hook", "GLKGfx: [#%u] HOOK %s this=0x%llx tramp=0x%llx (#%u)",
               nextSeq(), name, thisPtr, tramp, hookCallCount);
}

void GLKGfx::logRet(const char *name, uint64_t thisPtr, uint64_t retVal) {
    if (hookLogWanted(hookCallCount))
        GLKKLOG("hook", "GLKGfx: [#%u] RET  %s this=0x%llx ret=0x%llx (#%u)",
               nextSeq(), name, thisPtr, retVal, hookCallCount);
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