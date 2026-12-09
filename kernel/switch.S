/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * switch.S - SignetOS Synchronous Kernel Transitions
 *
 * Implements the control-flow transitions between user
 * compartments, threads, and the kernel:
 *
 *   1. THE SWITCHER (`sys_compartment_invoke`):
 *      Caller -> Callee -> Caller, where the callee is a compartment entry
 *      point or one of the kernel's own system calls. This is the only
 *      `CT = 1` sentry a compartment ever holds; every system call is an
 *      `OType::EntryPoint` record (`syscall::gate`) passed to it in `ca0`.
 *
 *      Pushes a `ReturnFrame` (callee-saved registers, integer and
 *      floating-point, and the five argument registers `ca1..ca5`) onto the
 *      thread's kernel stack (`mscratchc`),
 *      calls `__signetos_switcher_prepare` to resolve the target record and
 *      give the callee its stack slice, then enters it with a `CT = 2`
 *      return sentry in `cra`:
 *
 *        compartment callee   csp = its slice below the caller's,
 *                             cgp = its table, ca0..ca4 = args[0..4], every
 *                             other register scrubbed (the floating-point
 *                             ones too, and `fcsr`), caller's MIE restored.
 *        kernel callee        csp = its slice below the caller's,
 *             (ENTRY_FLAG_TRUSTED)  ca0..ca4 = args[0..4],
 *                             nothing scrubbed, interrupts stay masked.
 *
 *      On return, calls `__signetos_switcher_return` to pop the `ReturnFrame`,
 *      zeroes the callee's stack region, restores the caller's state and
 *      `MIE`, and scrubs all volatile registers (`ct0..ct6`, `ca1..ca7`,
 *      `ft0..ft11`, `fa0..fa7`).
 *      `ca0` carries the callee's checked return value, or the `Status` of a
 *      refused call.
 *
 *   2. THREAD CONTEXT SWITCHER (`sys_thread_switch`, `sys_trap_wait`,
 *      `sys_thread_exit`, `__thread_start`):
 *      Parks the outgoing context in `mscratchc->spill` (never on `t->ksp`)
 *      and runs `__signetos_thread_dispatch` / `__signetos_trap_wait` on
 *      `mscratchc->trap_stack`. `sys_thread_exit` pivots onto
 *      `mscratchc->trap_stack` directly so `thread::exit` can tear down the
 *      exiting thread's own stack and state page.
 *
 * INTERRUPT MASKING: see `asm_macros.h`. Every entry below masks first; the
 * caller's `MIE` is re-established only by the last few instructions before
 * control returns to user code, after every kernel frame has been popped.
 *
 * STACK ZEROING: a compartment never sees what other code left on the
 * thread's stack. Everything below the `csp` a compartment callee or a trap
 * handler starts with is zeroed just before it is entered, and the whole
 * slice it was lent (`callee_sp`, `handler_sp`) when the frame that lent it
 * is resumed. Both are done here and in `early_trap.S`, with
 * `__signetos_zero_stack` (section 3). The slices of frames skipped by an
 * unwind are zeroed by `unwind::resume`.
 *
 * POPPED FRAMES ARE NOT WIPED: once a frame is popped nothing reads it again
 * (every field is written before it is read, at push or by the C++ that set
 * the frame up) and no compartment holds the kernel stack's bounds.
 *
 * NO MACROS: every register sequence in this file is written out in place so
 * each path reads top to bottom. Only constants come from `asm_macros.h`: the
 * frame offsets (`RET_FRAME_*`, `TRAP_FRAME_*`, `FRAME_SP`), which
 * `switcher.cpp` and `trap.cpp` static_assert against the structs, and the
 * `mstatus`, `ENTRY_TRUSTED` and `Status` values.
 */

#include <signetos/asm_macros.h>

    .section .text, "ax", @progbits
    .option capmode
    .option norvc

/* =========================================================================
 * 1. THE SWITCHER (`sys_compartment_invoke`)
 * =========================================================================
 * Inputs:
 *   ca0       = target `OType::EntryPoint` handle (`CT = 18`)
 *   ca1..ca5  = arguments; the callee receives ca1..ca5 as its ca0..ca4
 * Output:
 *   ca0       = callee's return value, or `Status` if the call was refused
 */

    .align 4
    .globl sys_compartment_invoke
    .type sys_compartment_invoke, @function
sys_compartment_invoke:
    /*
     * 1. Mask interrupts (keeping the caller's `mstatus` in `t2`, a volatile
     *    register that is scrubbed on every exit path), read the current
     *    hart's kernel stack pointer from `mscratchc` (`ct0`) and verify that
     *    there is a kernel stack with enough space for a `ReturnFrame` plus
     *    the headroom its callee may need on it.
     */
    csrrci  t2, mstatus, MSTATUS_MIE
    csrr    ct3, mscratchc
    clc     ct0, CPU_KSP(ct3)
    gctag   t1, ct0
    beqz    t1, .Lno_kernel_stack
    gcbase  t1, ct0
    li      t3, RET_FRAME_MIN_FREE
    add     t1, t1, t3
    bltu    t0, t1, .Lno_kernel_stack

    /*
     * 2. Push a `ReturnFrame` onto the thread's kernel stack (`ct1`) and save
     *    the caller's callee-saved registers, previous kernel SP, and the
     *    five argument registers.
     */
    caddi   ct1, ct0, -RET_FRAME_SIZE
    csc     cra,   0(ct1)               /* ReturnFrame::ra */
    csc     csp,  FRAME_SP(ct1)         /* ReturnFrame::sp (full bounds) */
    csc     cgp,  32(ct1)               /* ReturnFrame::gp */
    csc     ct0, FRAME_LINK(ct1)        /* ReturnFrame::prev_ksp */
    csc     cs0,  64(ct1)               /* ReturnFrame::s[0..11] */
    csc     cs1,  80(ct1)
    csc     cs2,  96(ct1)
    csc     cs3, 112(ct1)
    csc     cs4, 128(ct1)
    csc     cs5, 144(ct1)
    csc     cs6, 160(ct1)
    csc     cs7, 176(ct1)
    csc     cs8, 192(ct1)
    csc     cs9, 208(ct1)
    csc     cs10, 224(ct1)
    csc     cs11, 240(ct1)
    csc     ctp, RET_FRAME_TP(ct1)      /* ReturnFrame::tp */
    csc     ca1, RET_FRAME_ARG0(ct1)
    csc     ca2, RET_FRAME_ARG1(ct1)
    csc     ca3, RET_FRAME_ARG2(ct1)
    csc     ca4, RET_FRAME_ARG3(ct1)
    csc     ca5, RET_FRAME_ARG4(ct1)
    sd      t2,  RET_FRAME_MSTATUS(ct1)
    sd      zero, RET_FRAME_FLAGS(ct1)
    csc     cnull, RET_FRAME_CALLEE_COMP(ct1) /* set by _prepare if it enters */
    /* The caller's callee-saved floating-point registers and `fcsr`
     * (asm_macros.h, FLOATING POINT). */
    fsd     fs0, RET_FRAME_FS0 + 0(ct1)
    fsd     fs1, RET_FRAME_FS0 + 8(ct1)
    fsd     fs2, RET_FRAME_FS0 + 16(ct1)
    fsd     fs3, RET_FRAME_FS0 + 24(ct1)
    fsd     fs4, RET_FRAME_FS0 + 32(ct1)
    fsd     fs5, RET_FRAME_FS0 + 40(ct1)
    fsd     fs6, RET_FRAME_FS0 + 48(ct1)
    fsd     fs7, RET_FRAME_FS0 + 56(ct1)
    fsd     fs8, RET_FRAME_FS0 + 64(ct1)
    fsd     fs9, RET_FRAME_FS0 + 72(ct1)
    fsd     fs10, RET_FRAME_FS0 + 80(ct1)
    fsd     fs11, RET_FRAME_FS0 + 88(ct1)
    frcsr   t3
    sd      t3,  RET_FRAME_FCSR(ct1)

    /*
     * 3. Resolve the target record (`ca0`), validate and narrow the caller's
     *    stack in C++ (`__signetos_switcher_prepare(entry_point, frame)`),
     *    running on the per-hart trap stack so no C++ ever touches `t->ksp`.
     *    On refusal (`a0 == 0`) the `Status` is already in `args[0]`: unwind
     *    the `ReturnFrame` and return it to the caller.
     */
    csrr    ct3, mscratchc
    clc     csp, CPU_TRAP_STACK(ct3)
    cmv     cs0, ct1                    /* cs0 = ReturnFrame* (caller's cs0 is saved) */
    cmv     ca1, ct1                    /* ca1 = ReturnFrame* */
    cjal    cra, __signetos_switcher_prepare
    cmv     ct1, cs0                    /* ct1 = ReturnFrame* */
    beqz    a0, .Lcomp_pop_frame

    /*
     * 4. Load the callee's environment. `ct0` = its `CT = 1` sentry, `ca0..ca4`
     *    = its five arguments, `cgp` = its table (null for the kernel). The
     *    `ReturnFrame` is now in `cpu->ksp`.
     */
    cmv     ct0, ca0
    ld      t2,  RET_FRAME_FLAGS(ct1)
    clc     ca0, RET_FRAME_ARG0(ct1)
    clc     ca1, RET_FRAME_ARG1(ct1)
    clc     ca2, RET_FRAME_ARG2(ct1)
    clc     ca3, RET_FRAME_ARG3(ct1)
    clc     ca4, RET_FRAME_ARG4(ct1)
    clc     cgp, RET_FRAME_CALLEE_GP(ct1)
    andi    t2, t2, ENTRY_TRUSTED
    bnez    t2, .Lenter_kernel

    /*
     * 4a. Compartment callee: zero everything below its `csp` (what the
     *     caller's own calls left there), give it the caller's `MIE`, scrub
     *     every other register, and jump (`cjalr` seals `.Lcomp_restore` into
     *     `cra` as a `CT = 2` return sentry).
     */
    clc     ct3, RET_FRAME_CALLEE_SP(ct1)
    mv      t4, t3                      /* up to its csp */
    cjal    cra, __signetos_zero_stack
    ld      t2,  RET_FRAME_MSTATUS(ct1)
    clc     csp, RET_FRAME_CALLEE_SP(ct1)
    andi    t2, t2, MSTATUS_MIE
    beqz    t2, 1f
    csrsi   mstatus, MSTATUS_MIE
1:
    /* Everything except ct0 (sentry), csp, cgp, ca0..ca4 and cra (set by cjalr). */
    cmv     ctp, cnull
    cmv     ct1, cnull
    cmv     ct2, cnull
    cmv     ct3, cnull
    cmv     ct4, cnull
    cmv     ct5, cnull
    cmv     ct6, cnull
    cmv     cs0, cnull
    cmv     cs1, cnull
    cmv     cs2, cnull
    cmv     cs3, cnull
    cmv     cs4, cnull
    cmv     cs5, cnull
    cmv     cs6, cnull
    cmv     cs7, cnull
    cmv     cs8, cnull
    cmv     cs9, cnull
    cmv     cs10, cnull
    cmv     cs11, cnull
    cmv     ca5, cnull
    cmv     ca6, cnull
    cmv     ca7, cnull
    /* And the floating-point registers, all of them, and `fcsr`. */
    fmv.d.x ft0, zero
    fmv.d.x ft1, zero
    fmv.d.x ft2, zero
    fmv.d.x ft3, zero
    fmv.d.x ft4, zero
    fmv.d.x ft5, zero
    fmv.d.x ft6, zero
    fmv.d.x ft7, zero
    fmv.d.x fs0, zero
    fmv.d.x fs1, zero
    fmv.d.x fa0, zero
    fmv.d.x fa1, zero
    fmv.d.x fa2, zero
    fmv.d.x fa3, zero
    fmv.d.x fa4, zero
    fmv.d.x fa5, zero
    fmv.d.x fa6, zero
    fmv.d.x fa7, zero
    fmv.d.x fs2, zero
    fmv.d.x fs3, zero
    fmv.d.x fs4, zero
    fmv.d.x fs5, zero
    fmv.d.x fs6, zero
    fmv.d.x fs7, zero
    fmv.d.x fs8, zero
    fmv.d.x fs9, zero
    fmv.d.x fs10, zero
    fmv.d.x fs11, zero
    fmv.d.x ft8, zero
    fmv.d.x ft9, zero
    fmv.d.x ft10, zero
    fmv.d.x ft11, zero
    fscsr   zero
    /* Jump through `cra`: the link replaces the sentry, so no register is
     * left holding it. */
    cmv     cra, ct0
    cmv     ct0, cnull
    cjalr   cra, cra

.Lcomp_restore:
    /*
     * 5. Callee returned via `cra` with its result in `ca0`. Mask, then pop
     *    the top `ReturnFrame` and scrub the callee's stack in C++
     *    (`__signetos_switcher_return(ret)` = `unwind::resume`), which also
     *    checks what the caller gets back in `ca0` and leaves it in
     *    `args[0]`. If the caller's compartment has been destroyed and swept
     *    it unwinds further; `a0` says what kind of frame it stopped at
     *    (UNWIND_*), and that frame sits just below the new `mscratchc`.
     */
    csrci   mstatus, MSTATUS_MIE
    csrr    ct0, mscratchc
    clc     csp, CPU_TRAP_STACK(ct0)
    cjal    cra, __signetos_switcher_return
    beqz    a0, .Lcomp_bad_return
    li      t0, UNWIND_TRAP_FRAME
    beq     a0, t0, .Lresume_trap_frame

    /*
     *    Resume a `ReturnFrame`: the one just popped, directly below
     *    `cpu->ksp`. Also the trap vector's way out when its unwind stops at a
     *    `ReturnFrame` (early_trap.S step 4).
     */
    .globl __signetos_resume_return_frame
__signetos_resume_return_frame:
    csrr    ct0, mscratchc
    clc     ct1, CPU_KSP(ct0)
    caddi   ct1, ct1, -RET_FRAME_SIZE   /* ct1 = ReturnFrame* to resume */
    /* Zero the whole slice the callee was lent (null for `thread_switch`). */
    clc     ct3, RET_FRAME_CALLEE_SP(ct1)
    gcbase  t4, ct3
    gclen   t5, ct3
    add     t4, t4, t5
    cjal    cra, __signetos_zero_stack

.Lcomp_pop_frame:
    /*
     * 6. Restore caller's callee-saved registers and full `csp`, load the
     *    caller's `ca0` from `args[0]`, scrub all volatile registers, and
     *    return. A refused call comes straight here: its callee never ran.
     */
    clc     cra,   0(ct1)               /* ReturnFrame::ra */
    clc     csp,  FRAME_SP(ct1)         /* ReturnFrame::sp (full bounds) */
    clc     cgp,  32(ct1)               /* ReturnFrame::gp */
    clc     ctp, RET_FRAME_TP(ct1)      /* ReturnFrame::tp */
    clc     cs0,  64(ct1)               /* ReturnFrame::s[0..11] */
    clc     cs1,  80(ct1)
    clc     cs2,  96(ct1)
    clc     cs3, 112(ct1)
    clc     cs4, 128(ct1)
    clc     cs5, 144(ct1)
    clc     cs6, 160(ct1)
    clc     cs7, 176(ct1)
    clc     cs8, 192(ct1)
    clc     cs9, 208(ct1)
    clc     cs10, 224(ct1)
    clc     cs11, 240(ct1)
    ld      t2,  RET_FRAME_MSTATUS(ct1)
    ld      t3,  RET_FRAME_FCSR(ct1)
    fscsr   t3
    fld     fs0, RET_FRAME_FS0 + 0(ct1)
    fld     fs1, RET_FRAME_FS0 + 8(ct1)
    fld     fs2, RET_FRAME_FS0 + 16(ct1)
    fld     fs3, RET_FRAME_FS0 + 24(ct1)
    fld     fs4, RET_FRAME_FS0 + 32(ct1)
    fld     fs5, RET_FRAME_FS0 + 40(ct1)
    fld     fs6, RET_FRAME_FS0 + 48(ct1)
    fld     fs7, RET_FRAME_FS0 + 56(ct1)
    fld     fs8, RET_FRAME_FS0 + 64(ct1)
    fld     fs9, RET_FRAME_FS0 + 72(ct1)
    fld     fs10, RET_FRAME_FS0 + 80(ct1)
    fld     fs11, RET_FRAME_FS0 + 88(ct1)
    clc     ca0, RET_FRAME_ARG0(ct1)

    /*
     * Common exit to user code. `t2` holds the caller's `mstatus` as sampled
     * on entry (every path that reaches here has loaded it): re-enable
     * interrupts only if the caller had them enabled. Every kernel frame has
     * been popped by now, so a trap taken between `csrsi` and `ret` carves
     * its `TrapFrame` from `mscratchc` over dead stack only.
     */
.Lscrub_caller_and_ret:
    cmv     ct0, cnull
    andi    t2, t2, MSTATUS_MIE
    beqz    t2, 1f
    csrsi   mstatus, MSTATUS_MIE
1:
    cmv     ct1, cnull
    cmv     ct2, cnull
    cmv     ct3, cnull
    cmv     ct4, cnull
    cmv     ct5, cnull
    cmv     ct6, cnull
    cmv     ca1, cnull
    cmv     ca2, cnull
    cmv     ca3, cnull
    cmv     ca4, cnull
    cmv     ca5, cnull
    cmv     ca6, cnull
    cmv     ca7, cnull
    fmv.d.x ft0, zero
    fmv.d.x ft1, zero
    fmv.d.x ft2, zero
    fmv.d.x ft3, zero
    fmv.d.x ft4, zero
    fmv.d.x ft5, zero
    fmv.d.x ft6, zero
    fmv.d.x ft7, zero
    fmv.d.x fa0, zero
    fmv.d.x fa1, zero
    fmv.d.x fa2, zero
    fmv.d.x fa3, zero
    fmv.d.x fa4, zero
    fmv.d.x fa5, zero
    fmv.d.x fa6, zero
    fmv.d.x fa7, zero
    fmv.d.x ft8, zero
    fmv.d.x ft9, zero
    fmv.d.x ft10, zero
    fmv.d.x ft11, zero
    ret

.Lenter_kernel:
    /*
     *     Kernel callee (`ENTRY_FLAG_TRUSTED`): pivot onto the narrowed slice
     *     of the caller's stack and call. Interrupts stay masked; nothing is
     *     scrubbed, the kernel keeps the caller's registers to itself and the
     *     return path scrubs them. It leaves the floating-point registers as
     *     they are: no kernel code computes in them.
     *     TODO: revisit
     */
    clc     csp, RET_FRAME_CALLEE_SP(ct1)
    cmv     cs0, cnull
    cmv     cra, ct0                    /* as in 4a: no register keeps the sentry */
    cmv     ct0, cnull
    cmv     ct1, cnull
    cjalr   cra, cra
    j       .Lcomp_restore

.Lno_kernel_stack:
    /*
     * No kernel stack, or no room on it: nothing was pushed. Hand the caller
     * `Status::NoKernelStack` through the common exit, which also restores its
     * `MIE` from `t2`.
     */
    li      a0, STATUS_NO_KERNEL_STACK
    j       .Lscrub_caller_and_ret

.Lcomp_bad_return:
    /*
     * Nothing to return to: a return sentry was used without a matching
     * `ReturnFrame` (replayed, or consumed by an earlier return), or every
     * frame beneath was in a destroyed compartment (`unwind::resume` says
     * which on the console). Either way the thread ends. `csp` is the kernel
     * stack here.
     */
    li      a0, -1
    cjal    cra, sys_thread_exit
    unimp                               /* host context: thread::exit returned */

.Lresume_trap_frame:
    /*
     * The unwind stopped at a `TrapFrame` (the frames above it were in
     * destroyed compartments): leave through the trap vector's restore
     * sequence, which derives the frame from `mscratchc` and `mret`s.
     * Interrupts are masked, as that sequence requires.
     */
    j       __signetos_resume_trap_frame
    .size sys_compartment_invoke, . - sys_compartment_invoke


/* =========================================================================
 * 2. THREAD CONTEXT SWITCHER (`sys_thread_switch` & lifecycle helpers)
 * ========================================================================= */

    .align 4
    .globl sys_trap_wait
    .type sys_trap_wait, @function
sys_trap_wait:
    /*
     * The interrupt handler's wait (thread.hpp, THE INTERRUPT HANDLER):
     * parks its caller exactly as `sys_thread_switch` does, then calls
     * `__signetos_trap_wait(next, saved_frame, event)` instead of
     * `__signetos_thread_dispatch(thread_handle, saved_frame)`. Which one
     * goes in `ct2`, a temporary its callers do not keep.
     */
    csrci   mstatus, MSTATUS_MIE
    llc     ct2, __signetos_trap_wait
    j       .Lpark
    .size sys_trap_wait, . - sys_trap_wait

    .align 4
    .globl sys_thread_switch
    .type sys_thread_switch, @function
sys_thread_switch:
    /* Mask interrupts and park the caller into `mscratchc->spill` to resume
     * at `.Lswitch_resume`, masked. */
    csrci   mstatus, MSTATUS_MIE
    llc     ct2, __signetos_thread_dispatch
.Lpark:
    /*
     * Synchronous call (from the switcher or host C++), so `ct0..ct6`,
     * `ca1..ca7`, `ft0..ft11`, and `fa0..fa7` are caller-saved (and scrubbed
     * by `.Lcomp_restore` before returning to user code). Save only the
     * callee-saved registers into `mscratchc->spill`, then dispatch on
     * `mscratchc->trap_stack`.
     */
    csrr    ct1, mscratchc              /* ct1 = Cpu* */
    clc     ct0, CPU_SPILL(ct1)         /* ct0 = active spill TrapFrame* */
    csc     cra,   0(ct0)
    csc     csp,  16(ct0)
    csc     cgp,  32(ct0)
    csc     cnull, FRAME_LINK(ct0)      /* spill frame is not on ksp */
    csc     cs0, 176(ct0)
    csc     cs1, 192(ct0)
    csc     cs2, 208(ct0)
    csc     cs3, 224(ct0)
    csc     cs4, 240(ct0)
    csc     cs5, 256(ct0)
    csc     cs6, 272(ct0)
    csc     cs7, 288(ct0)
    csc     cs8, 304(ct0)
    csc     cs9, 320(ct0)
    csc     cs10, 336(ct0)
    csc     cs11, 352(ct0)
    csc     ctp, FRAME_TP(ct0)
    llc     ct3, .Lswitch_resume
    csc     ct3, TRAP_FRAME_MEPCC(ct0)
    fsd     fs0, TRAP_FRAME_F0 + 64(ct0)
    fsd     fs1, TRAP_FRAME_F0 + 72(ct0)
    fsd     fs2, TRAP_FRAME_F0 + 144(ct0)
    fsd     fs3, TRAP_FRAME_F0 + 152(ct0)
    fsd     fs4, TRAP_FRAME_F0 + 160(ct0)
    fsd     fs5, TRAP_FRAME_F0 + 168(ct0)
    fsd     fs6, TRAP_FRAME_F0 + 176(ct0)
    fsd     fs7, TRAP_FRAME_F0 + 184(ct0)
    fsd     fs8, TRAP_FRAME_F0 + 192(ct0)
    fsd     fs9, TRAP_FRAME_F0 + 200(ct0)
    fsd     fs10, TRAP_FRAME_F0 + 208(ct0)
    fsd     fs11, TRAP_FRAME_F0 + 216(ct0)
    frcsr   t3
    sd      t3, TRAP_FRAME_FCSR(ct0)
    csc     cnull, TRAP_FRAME_HANDLER_SP(ct0) /* no handler stack to zero */
    sd      zero, TRAP_FRAME_MSTATUS(ct0)     /* MPIE = 0: resumes masked */
    sd      zero, TRAP_FRAME_FLAGS(ct0)

    /*
     * 2. Call the C++ in `ct2` with `(ca0, saved_frame, ca1)` on the per-hart
     *    trap stack. A switch that is made leaves from there; it comes back
     *    only to refuse, with the `Status` in `saved_frame->a[0]`, and then
     *    this spill frame is resumed at once, masked.
     */
    clc     csp, CPU_TRAP_STACK(ct1)
    cmv     ca2, ca1
    cmv     ca1, ct0
    cjalr   cra, ct2
    li      t0, MSTATUS_MPIE
    csrc    mstatus, t0
    j       __signetos_resume_spill

.Lswitch_resume:
    /*
     * 3. Resumed, with every register as the caller left it and the switch's
     *    `Status` in `a0`: back to the caller -- the switcher's return path,
     *    which restores the caller's `MIE`, or the host loop, which never
     *    unmasks.
     */
    ret
    .size sys_thread_switch, . - sys_thread_switch

    /*
     * `sys_thread_exit(int status)`
     * Masks interrupts and pivots `csp` onto this hart's `trap_stack` before
     * calling `__signetos_thread_exit` (`thread::exit`), so tearing down the
     * thread's user stack and `state_page` never frees the stack we are
     * running on.
     */
    .align 4
    .globl sys_thread_exit
    .type sys_thread_exit, @function
sys_thread_exit:
    csrci   mstatus, MSTATUS_MIE
    csrr    ct0, mscratchc
    clc     csp, CPU_TRAP_STACK(ct0)
    cjal    cra, __signetos_thread_exit
    unimp
    .size sys_thread_exit, . - sys_thread_exit

    /*
     * `__thread_start`
     * Where a new thread starts (`thread::create` parks it here): `ct0` =
     * entry sentry, `ca0` = `initial_arg`, `cgp` = compartment cap table,
     * `csp` = `user_sp`, `t2` = the `MIE` its entry runs with: set for an
     * ordinary thread, clear for an interrupt handler
     * (`thread::install_handler`). If the entry ever returns, the thread
     * ends: `sys_thread_exit` pivots onto the per-hart trap stack (the user
     * stack is whatever the entry left behind).
     *
     * The entry sentry was resolved when the thread was created. If its
     * compartment has been destroyed and swept since, `ct0` has lost its tag
     * (the sweep scans the frame it was loaded from): jumping to it would
     * fault in kernel text and halt the machine, so the thread ends instead.
     * Otherwise it moves to `cra` for the jump, which replaces it with the
     * link, so the thread never holds it.
     */
    .align 4
    .globl __thread_start
    .type __thread_start, @function
__thread_start:
    gctag   t1, ct0
    beqz    t1, 1f
    andi    t2, t2, MSTATUS_MIE
    csrs    mstatus, t2
    cmv     ct2, cnull
    cmv     cra, ct0
    cmv     ct0, cnull
    cjalr   cra, cra
    csrci   mstatus, MSTATUS_MIE
    li      a0, 0
    cjal    cra, sys_thread_exit
    unimp
1:
    li      a0, -1
    cjal    cra, sys_thread_exit
    unimp
    .size __thread_start, . - __thread_start


/* =========================================================================
 * 3. STACK ZEROING (`__signetos_zero_stack`)
 * =========================================================================
 * Zeroes `[base(ct3), t4)`: `ct3` is a stack capability (its address is
 * ignored), `t4` the address to stop at -- its `csp` to zero below a stack
 * pointer, its top to zero all of it. Nothing if `ct3` is untagged. Both ends
 * are 16-byte aligned: every stack slice is (`switcher::narrow_stack`).
 * Clobbers `ct3`, `t5`; called with `cjal cra` and returns with `ret`.
 * Interrupts are masked throughout.
 */
    .align 4
    .globl __signetos_zero_stack
    .type __signetos_zero_stack, @function
__signetos_zero_stack:
    gctag   t5, ct3
    beqz    t5, 2f
    gcbase  t5, ct3
    scaddr  ct3, ct3, t5                /* from the base */
1:
    bgeu    t3, t4, 2f
    csc     cnull, 0(ct3)
    caddi   ct3, ct3, 16
    j       1b
2:
    ret
    .size __signetos_zero_stack, . - __signetos_zero_stack
