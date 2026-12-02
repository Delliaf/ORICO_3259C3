#ifndef JM_SFR_SDCC_H
#define JM_SFR_SDCC_H
/* Isolated compiler probe only. No validated JMicron physical map. */
#if !defined(JM_TARGET_COMPILE_ONLY) || !defined(__SDCC_mcs51)
#error "SDCC MCS51 compile-only probe required"
#endif
__sfr __at (0x81) JM_SP;
__sfr __at (0x82) JM_DPL;
__sfr __at (0x83) JM_DPH;
__sfr __at (0xa8) JM_IE;
__sfr __at (0xd0) JM_PSW;
__sfr __at (0xe0) JM_ACC;
__sfr __at (0xf0) JM_B;
__sbit __at (0xaf) JM_EA;
__sbit __at (0xd7) JM_CY;
/* Neutral names for unproven vendor extension registers. */
__sfr __at (0x84) JM_SFR_84;
__sfr __at (0x85) JM_SFR_85;
__sfr __at (0x86) JM_SFR_86;
__sfr __at (0x96) JM_SFR_96;
__sfr __at (0x97) JM_SFR_97;
__sfr __at (0xa6) JM_SFR_A6;
__sfr __at (0xe6) JM_SFR_E6;
#endif
