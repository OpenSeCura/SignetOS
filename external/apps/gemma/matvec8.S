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
 * matvec8.S - The 8-bit multiply kernel, for CHERI RISC-V
 *
 *   void gemma_matvec8(const uint64_t* weights, const uint64_t* acts,
 *                      uint64_t groups, uint64_t cols, uint64_t* lanes_out);
 *
 * Computes the four packed 64-bit lane sums (`s0..s3`, two 32-bit rows each)
 * for each of `groups` groups of 8 rows over `cols` columns (multiple of 4),
 * matching `Engine::matvec8` (engine.hpp, MATVEC). Used by the 262,144-row
 * output head (`embedding_`), `ple_model_`, and 8-bit models (Gemma 3 270M).
 *
 * WHY ASSEMBLY
 *   Under CHERI QEMU emulation, loads and capability steps (`caddi`) dominate.
 *   Processing 4 groups (32 rows) in parallel keeps all 16 accumulators in
 *   registers, cuts activation loads and unpacking by 4x, and unrolling 8
 *   columns per loop iteration cuts capability steps by 8x on `acts` and 2x
 *   on `weights`.
 *
 * REGISTERS (4-group loop)
 *   ca0, ca2, ca3, ca4   weight pointers for groups g, g+1, g+2, g+3
 *   ca1                  activations pointer
 *   a5, a6, a7, t6       accumulators s0..s3 of group g
 *   ra, s0, s1, s2       accumulators s0..s3 of group g+1
 *   s3, s4, s5, s6       accumulators s0..s3 of group g+2
 *   s7, s8, s9, s10      accumulators s0..s3 of group g+3
 *   t0                   four packed 16-bit activations
 *   t1                   one unpacked 16-bit activation
 *   t2                   one 64-bit word of 8 weights
 *   t3                   scratch
 *   t4                   LANES mask (0x000000FF000000FF)
 *   t5                   8-column block counter
 */

    .text
    .option capmode
    .option norvc

#define FRAME        272
#define SAVE_ACTS    208     /* ca1: activations pointer */
#define SAVE_OUT     224     /* ca4: lanes_out pointer */
#define SAVE_GROUPS  240     /* remaining groups */
#define SAVE_COLS    248     /* cols (multiple of 4) */
#define SAVE_STRIDE  256     /* cols * 8 bytes per group */

/* Accumulate one 64-bit weight word (8 rows) times activation `t1` into four
 * lane accumulators `r0..r3`. */
.macro ACCUM_ONE wptr, offset, r0, r1, r2, r3
    ld      t2, \offset(\wptr)
    and     t3, t2, t4
    mul     t3, t3, t1
    add     \r0, \r0, t3
    srli    t3, t2, 8
    and     t3, t3, t4
    mul     t3, t3, t1
    add     \r1, \r1, t3
    srli    t3, t2, 16
    and     t3, t3, t4
    mul     t3, t3, t1
    add     \r2, \r2, t3
    srli    t3, t2, 24
    and     t3, t3, t4
    mul     t3, t3, t1
    add     \r3, \r3, t3
.endm

/* One column across 4 groups (32 rows). */
.macro COL_4G offset, shift
.if \shift != 0
    slli    t1, t0, \shift
    srli    t1, t1, 48
.else
    srli    t1, t0, 48
.endif
    ACCUM_ONE ca0, \offset, a5, a6, a7, t6
    ACCUM_ONE ca2, \offset, ra, s0, s1, s2
    ACCUM_ONE ca3, \offset, s3, s4, s5, s6
    ACCUM_ONE ca4, \offset, s7, s8, s9, s10
.endm

/* Four columns across 4 groups (one activation word = 4 x 16-bit acts). */
.macro QUAD_4G idx
    ld      t0, (8 * \idx)(ca1)
    COL_4G  (32 * \idx),      48
    COL_4G  (32 * \idx + 8),  32
    COL_4G  (32 * \idx + 16), 16
    COL_4G  (32 * \idx + 24), 0
.endm

/* One column for the single-group tail path (8 rows). */
.macro COL_1G offset, shift
.if \shift != 0
    slli    t1, t0, \shift
    srli    t1, t1, 48
.else
    srli    t1, t0, 48
.endif
    ACCUM_ONE ca0, \offset, a5, a6, a7, t6
.endm

.macro QUAD_1G idx
    ld      t0, (8 * \idx)(ca1)
    COL_1G  (32 * \idx),      48
    COL_1G  (32 * \idx + 8),  32
    COL_1G  (32 * \idx + 16), 16
    COL_1G  (32 * \idx + 24), 0
.endm

    .align 4
    .globl gemma_matvec8
    .type gemma_matvec8, @function
gemma_matvec8:
    caddi   csp, csp, -FRAME
    csc     cra,   0(csp)
    csc     cs0,  16(csp)
    csc     cs1,  32(csp)
    csc     cs2,  48(csp)
    csc     cs3,  64(csp)
    csc     cs4,  80(csp)
    csc     cs5,  96(csp)
    csc     cs6, 112(csp)
    csc     cs7, 128(csp)
    csc     cs8, 144(csp)
    csc     cs9, 160(csp)
    csc     cs10, 176(csp)
    csc     cs11, 192(csp)

    beqz    a2, .Ldone
    beqz    a3, .Ldone

    csc     ca1, SAVE_ACTS(csp)
    csc     ca4, SAVE_OUT(csp)
    sd      a2,  SAVE_GROUPS(csp)
    sd      a3,  SAVE_COLS(csp)
    slli    t0,  a3, 3                  /* stride = cols * 8 bytes */
    sd      t0,  SAVE_STRIDE(csp)

    li      t4, 0xFF
    slli    t3, t4, 32
    or      t4, t4, t3                  /* LANES = 0x000000FF000000FF */

    li      t0, 4
    bltu    a2, t0, .Lgroup1

.Lgroup4:
    ld      t0, SAVE_STRIDE(csp)
    cadd    ca2, ca0, t0
    cadd    ca3, ca2, t0
    cadd    ca4, ca3, t0
    clc     ca1, SAVE_ACTS(csp)

    li      a5,  0
    li      a6,  0
    li      a7,  0
    li      t6,  0
    li      ra,  0
    li      s0,  0
    li      s1,  0
    li      s2,  0
    li      s3,  0
    li      s4,  0
    li      s5,  0
    li      s6,  0
    li      s7,  0
    li      s8,  0
    li      s9,  0
    li      s10, 0

    ld      t5, SAVE_COLS(csp)
    srli    t5, t5, 3                   /* 8-column blocks */
    beqz    t5, .Lcol4_tail

.Lblock4:
    QUAD_4G 0
    QUAD_4G 1
    caddi   ca0, ca0, 64
    caddi   ca2, ca2, 64
    caddi   ca3, ca3, 64
    caddi   ca4, ca4, 64
    caddi   ca1, ca1, 16
    addi    t5, t5, -1
    bnez    t5, .Lblock4

.Lcol4_tail:
    ld      t5, SAVE_COLS(csp)
    andi    t5, t5, 4
    beqz    t5, .Lstore4
    QUAD_4G 0
    caddi   ca4, ca4, 32

.Lstore4:
    clc     ct0, SAVE_OUT(csp)
    sd      a5,    0(ct0)
    sd      a6,    8(ct0)
    sd      a7,   16(ct0)
    sd      t6,   24(ct0)
    sd      ra,   32(ct0)
    sd      s0,   40(ct0)
    sd      s1,   48(ct0)
    sd      s2,   56(ct0)
    sd      s3,   64(ct0)
    sd      s4,   72(ct0)
    sd      s5,   80(ct0)
    sd      s6,   88(ct0)
    sd      s7,   96(ct0)
    sd      s8,  104(ct0)
    sd      s9,  112(ct0)
    sd      s10, 120(ct0)
    caddi   ct0, ct0, 128
    csc     ct0, SAVE_OUT(csp)

    /* ca4 now points to the start of group g+4. */
    cmv     ca0, ca4

    ld      t1, SAVE_GROUPS(csp)
    addi    t1, t1, -4
    sd      t1, SAVE_GROUPS(csp)
    li      t0, 4
    bgeu    t1, t0, .Lgroup4
    beqz    t1, .Ldone

.Lgroup1:
    clc     ca1, SAVE_ACTS(csp)
    li      a5, 0
    li      a6, 0
    li      a7, 0
    li      t6, 0

    ld      t5, SAVE_COLS(csp)
    srli    t5, t5, 3
    beqz    t5, .Lcol1_tail

.Lblock1:
    QUAD_1G 0
    QUAD_1G 1
    caddi   ca0, ca0, 64
    caddi   ca1, ca1, 16
    addi    t5, t5, -1
    bnez    t5, .Lblock1

.Lcol1_tail:
    ld      t5, SAVE_COLS(csp)
    andi    t5, t5, 4
    beqz    t5, .Lstore1
    QUAD_1G 0
    caddi   ca0, ca0, 32

.Lstore1:
    clc     ct0, SAVE_OUT(csp)
    sd      a5,   0(ct0)
    sd      a6,   8(ct0)
    sd      a7,  16(ct0)
    sd      t6,  24(ct0)
    caddi   ct0, ct0, 32
    csc     ct0, SAVE_OUT(csp)

    ld      t1, SAVE_GROUPS(csp)
    addi    t1, t1, -1
    sd      t1, SAVE_GROUPS(csp)
    bnez    t1, .Lgroup1

.Ldone:
    clc     cra,   0(csp)
    clc     cs0,  16(csp)
    clc     cs1,  32(csp)
    clc     cs2,  48(csp)
    clc     cs3,  64(csp)
    clc     cs4,  80(csp)
    clc     cs5,  96(csp)
    clc     cs6, 112(csp)
    clc     cs7, 128(csp)
    clc     cs8, 144(csp)
    clc     cs9, 160(csp)
    clc     cs10, 176(csp)
    clc     cs11, 192(csp)
    caddi   csp, csp, FRAME
    ret
    .size gemma_matvec8, . - gemma_matvec8
