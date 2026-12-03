#ifndef JM_PLATFORM_H
#define JM_PLATFORM_H
#include <stdint.h>
#include <stddef.h>
/* Logical addresses only for baseline 105.1.0.7. W1 and W2 are deliberately
 * separate namespaces. Neither a hardware datasheet nor a release ABI. */
#define JM_SFR_SP       0x81u
#define JM_SFR_DPL      0x82u
#define JM_SFR_DPH      0x83u
#define JM_SFR_PSW      0xd0u
#define JM_SFR_ACC      0xe0u
#define JM_SFR_B        0xf0u
#define JM_SFR_IE       0xa8u
#define JM_PSW_CY_MASK  0x80u
#define JM_PSW_RS_MASK  0x18u
#define JM_IE_EA_MASK   0x80u
/* Candidate extension, not a physical alias/selector guarantee. */
#define JM_W2_SFR_DP1L_CANDIDATE 0x84u
#define JM_W2_SFR_DP1H_CANDIDATE 0x85u
#define JM_W2_SFR_DPSEL_CANDIDATE 0x86u
#define JM_W1_SFR_CONTEXT96 0x96u
#define JM_W1_SFR_CONTEXT97 0x97u
#define JM_W1_SFR_MASK_A6   0xa6u
#define JM_W1_SFR_CONFIG_E6 0xe6u
/* W1 b0 A480 and 9CBF; physical pad function and status producer unknown. */
#define JM_W1_PAD_GATE_F19F  0xf19fu
#define JM_W1_PAD_INPUT_F211 0xf211u
#define JM_W1_PAD_INPUT_F311 0xf311u
#define JM_W1_PAD_CFG_FA0D   0xfa0du
#define JM_W1_B0_MASK_FCD8   0xfcd8u
#define JM_W1_MODE_FC02      0xfc02u
#define JM_W1_MODE_REINIT    2u
#define JM_W1_MODE_CONSUMED  0xffu
/* W2 B10B/6DBB. These are byte-level software records, not a DMA struct. */
#define JM_W2_RECORD_PTR     0x3fe0u
#define JM_W2_RECORD_BASE    0x3fe3u
#define JM_W2_RECORD_STRIDE  8u
#define JM_W2_PRIMARY_COUNT  32u
#define JM_W2_RECORD_COUNT   64u
#define JM_W2_ALT_DELTA      0x100u
#define JM_W2_RECORD_INIT_4B07 0x4b07u
#define JM_W2_INDEX_7808     0x7808u
#define JM_W2_CONTEXT_7806   0x7806u
#define JM_W2_BYTE_780E      0x780eu
#define JM_W2_BYTE_780F      0x780fu
#define JM_W2_INDEX_MASK     0x1fu
#define JM_W2_STATE_FREE     0u
#define JM_W2_STATE_ALLOCATED 1u
#define JM_W2_STATE_STAGE2   2u
#define JM_W2_STATE_STAGE3   3u
#define JM_W2_FIS_STAGING    0x6300u
#define JM_W2_FIS_TYPE_BYTE  0x6313u
#define JM_W2_FIS_H2D_VALUE  0x27u
#define JM_W2_FIS_D2H_VALUE  0x34u
#define JM_W2_EVENTS_INPUT   0x634cu
#define JM_W2_EVENTS_SHADOW  0x4b00u
#define JM_W2_USB_IDDQ_CANDIDATE 0x7280u
#define JM_W2_USB_IDDQ_MASK  0x20u
/* Only a byte-layout declaration; never overlay MMIO with C bitfields. */
struct jm_w2_record_layout {
    uint8_t state;
    uint8_t snapshot_7806;
    uint8_t snapshot_780f;
    uint8_t snapshot_780e;
    uint8_t alternate_marker;
    uint8_t unknown[3];
};
typedef char jm_record_size_check[(sizeof(struct jm_w2_record_layout)==8)?1:-1];
typedef char jm_record_alt_offset_check[(offsetof(struct jm_w2_record_layout,alternate_marker)==4)?1:-1];
/* W2 59F7/5A10 generic pointer type tags. For FE the page source is unknown. */
enum jm_space { JM_IRAM=0, JM_XDATA=1, JM_PDATA_UNRESOLVED=2, JM_CODE=3, JM_NO_WRITE=4 };
#define JM_PTR_TYPE_IRAM 0u
#define JM_PTR_TYPE_XDATA 1u
#define JM_PTR_TYPE_PDATA 0xfeu
#endif
