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
 * matvec4.S - The 4-bit multiply kernel, for CHERI RISC-V
 *
 *   void gemma_matvec4(const uint64_t* stream, const uint64_t* acts,
 *                      uint64_t groups, uint64_t blocks, int64_t* totals);
 *
 * The same sums as `Engine::matvec4_totals` (engine.hpp, MATVEC4), which is
 * what runs everywhere else and what this is checked against when a model
 * is loaded (`Engine::kernel_error`). For each group of 15 rows of a 4-bit
 * matrix it writes the rows' 15 totals: over the group's blocks, the block's
 * scale times (the sum of weight * activation over the block's 32 columns,
 * less the block's correction).
 *
 * WHY ASSEMBLY
 *   Under emulation a store costs as much as sixty additions and a load as
 *   much as eight, so the 15 totals, the 5 lanes and everything the columns
 *   need must stay in registers from the first block of a group to the
 *   last: 28 registers, which is every one there is but `sp`, `gp` and
 *   `tp`. The compiler, given the same loops, keeps the totals on the stack
 *   and reloads and stores all of them for every block.
 *
 * REGISTERS
 *   ca0          the stream: a block is 32 words of weights, then 4 of scales
 *   ca1          the activations: a block is 8 words, then its correction
 *   a2..a6       the lanes: rows i, i + 5 and i + 10, 20 bits apart
 *   t0           four activations (in a block); the correction (after it)
 *   t1           one activation; a word of scales
 *   t2           a word of weights; one scale
 *   t3           scratch
 *   t4           the mask that picks nibbles 0, 5 and 10
 *   t5           blocks left in the group
 *   a7 s0..s11 t6 ra   the totals of rows 0..14
 *
 * A block's 32 columns are written out (COLUMN, 32 times) rather than
 * looped over: stepping a capability is a call into the emulator too, and
 * this way the two pointers step once a block.
 */

    .text
    .option capmode
    .option norvc

#define FRAME        256
#define SAVE_ACTS    208     /* the activations, for each group again */
#define SAVE_TOTALS  224     /* where the next group's totals go */
#define SAVE_GROUPS  240     /* groups left */
#define SAVE_BLOCKS  248     /* blocks in a group */

/* One column: the word of weights at `offset`, times the activation in bits
 * [48 - shift, 64 - shift) of t0. */
.macro COLUMN offset, shift
    ld      t2, \offset(ca0)
    slli    t1, t0, \shift
    srli    t1, t1, 48
    and     t3, t2, t4
    mul     t3, t3, t1
    add     a2, a2, t3
    srli    t3, t2, 4
    and     t3, t3, t4
    mul     t3, t3, t1
    add     a3, a3, t3
    srli    t3, t2, 8
    and     t3, t3, t4
    mul     t3, t3, t1
    add     a4, a4, t3
    srli    t3, t2, 12
    and     t3, t3, t4
    mul     t3, t3, t1
    add     a5, a5, t3
    srli    t3, t2, 16
    and     t3, t3, t4
    mul     t3, t3, t1
    add     a6, a6, t3
.endm

/* Four columns: the activations at `index` and the weights after them. */
.macro COLUMNS index
    ld      t0, (8 * \index)(ca1)
    COLUMN  (32 * \index), 48
    COLUMN  (32 * \index + 8), 32
    COLUMN  (32 * \index + 16), 16
    COLUMN  (32 * \index + 24), 0
.endm

/* One row's block: lane (`left`, `right`: shifts that leave the lane alone
 * in t3) of `sum`, less the correction in t0, times the scale in bits
 * [48 - shift, 64 - shift) of t1, added to `total`. */
.macro ROW total, sum, left, right, shift
    slli    t3, \sum, \left
    srli    t3, t3, \right
    sub     t3, t3, t0
    slli    t2, t1, \shift
    srai    t2, t2, 48
    mul     t3, t3, t2
    add     \total, \total, t3
.endm

    .align 4
    .globl gemma_matvec4
    .type gemma_matvec4, @function
gemma_matvec4:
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
    csc     ca1, SAVE_ACTS(csp)
    csc     ca4, SAVE_TOTALS(csp)
    sd      a2, SAVE_GROUPS(csp)
    sd      a3, SAVE_BLOCKS(csp)
    beqz    a2, .Ldone
    beqz    a3, .Ldone

    li      t4, 15                      /* nibble 0 */
    slli    t3, t4, 20
    or      t4, t4, t3                  /* ... and 5 */
    slli    t3, t3, 20
    or      t4, t4, t3                  /* ... and 10 */

.Lgroup:
    li      a7, 0
    li      s0, 0
    li      s1, 0
    li      s2, 0
    li      s3, 0
    li      s4, 0
    li      s5, 0
    li      s6, 0
    li      s7, 0
    li      s8, 0
    li      s9, 0
    li      s10, 0
    li      s11, 0
    li      t6, 0
    li      ra, 0
    ld      t5, SAVE_BLOCKS(csp)
    clc     ca1, SAVE_ACTS(csp)

.Lblock:
    li      a2, 0
    li      a3, 0
    li      a4, 0
    li      a5, 0
    li      a6, 0
    COLUMNS 0
    COLUMNS 1
    COLUMNS 2
    COLUMNS 3
    COLUMNS 4
    COLUMNS 5
    COLUMNS 6
    COLUMNS 7

    /* The block's 15 sums into the rows' totals. Lane 0 is bits 0..19 of a
     * sum, lane 1 bits 20..39, lane 2 the rest. */
    ld      t0, 64(ca1)                 /* the correction */
    ld      t1, 256(ca0)                /* scales of rows 0..3 */
    ROW     a7,  a2, 44, 44, 48
    ROW     s0,  a3, 44, 44, 32
    ROW     s1,  a4, 44, 44, 16
    ROW     s2,  a5, 44, 44, 0
    ld      t1, 264(ca0)                /* rows 4..7 */
    ROW     s3,  a6, 44, 44, 48
    ROW     s4,  a2, 24, 44, 32
    ROW     s5,  a3, 24, 44, 16
    ROW     s6,  a4, 24, 44, 0
    ld      t1, 272(ca0)                /* rows 8..11 */
    ROW     s7,  a5, 24, 44, 48
    ROW     s8,  a6, 24, 44, 32
    ROW     s9,  a2, 0, 40, 16
    ROW     s10, a3, 0, 40, 0
    ld      t1, 280(ca0)                /* rows 12..14 */
    ROW     s11, a4, 0, 40, 48
    ROW     t6,  a5, 0, 40, 32
    ROW     ra,  a6, 0, 40, 16

    caddi   ca0, ca0, 288
    caddi   ca1, ca1, 72
    addi    t5, t5, -1
    bnez    t5, .Lblock

    /* The group's totals, and on to the next. */
    clc     ct0, SAVE_TOTALS(csp)
    sd      a7,    0(ct0)
    sd      s0,    8(ct0)
    sd      s1,   16(ct0)
    sd      s2,   24(ct0)
    sd      s3,   32(ct0)
    sd      s4,   40(ct0)
    sd      s5,   48(ct0)
    sd      s6,   56(ct0)
    sd      s7,   64(ct0)
    sd      s8,   72(ct0)
    sd      s9,   80(ct0)
    sd      s10,  88(ct0)
    sd      s11,  96(ct0)
    sd      t6,  104(ct0)
    sd      ra,  112(ct0)
    caddi   ct0, ct0, 120
    csc     ct0, SAVE_TOTALS(csp)
    ld      t1, SAVE_GROUPS(csp)
    addi    t1, t1, -1
    sd      t1, SAVE_GROUPS(csp)
    bnez    t1, .Lgroup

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
    .size gemma_matvec4, . - gemma_matvec4
