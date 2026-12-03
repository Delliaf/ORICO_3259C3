#include "cpu.h"
#include <string.h>

struct step { w1_cpu s; struct emu_fault f; enum emu_profile profile; const uint8_t *map; unsigned ie_enabled, taskfile_latch, service_readback, service_queue, service_dispatch, service_integrity, service_gate, service_deferred, service_event, startup_latches; };
static void fail(struct step *t, enum emu_reason r, enum emu_space space, unsigned addr, unsigned write) {
    if (!t->f.reason) { t->f.reason=r; t->f.space=space; t->f.address=(uint16_t)addr; t->f.write=(uint8_t)write; }
}
static uint8_t code(struct step *t, uint16_t a) {
    if (t->map && t->map[a]!=1) {
        fail(t,t->map[a]==2?EMU_MASK_ROM:EMU_CODE,EMU_CODE_SPACE,a,0); return 0;
    }
    if (!t->s.code || a>=t->s.code_size) { fail(t,EMU_CODE,EMU_CODE_SPACE,a,0); return 0; }
    return t->s.code[a];
}
static uint8_t next(struct step *t) { uint16_t p=t->s.pc++; return code(t,p); }
/* Candidate page source only in explicitly selected experimental profile. */
static unsigned page_sfr(enum emu_profile profile) {
    return profile==EMU_PAGE_A0_HYPOTHESIS?0xa0u:profile==EMU_PAGE_96_HYPOTHESIS?0x96u:0u;
}
static unsigned core_direct(const struct step *t,unsigned a) {
    return (t->service_dispatch && (a==0x96 || a==0x9a || a==0x9b)) || (t->service_queue && (a==0xc4 || a==0xc5)) || (t->service_readback && a>=0xfc && a<=0xff) || (t->ie_enabled && a==0xa8) || (t->profile!=EMU_FLAT && a>=0x84 && a<=0x86) || (page_sfr(t->profile)!=0 && a==page_sfr(t->profile)) || a<128 || a==0x81 || a==0x82 || a==0x83 || a==0xd0 || a==0xe0 || a==0xf0;
}
/* Scope each observation to a decoded original instruction site and opcode.
 * No general SFR access, automatic ready state, UART transmission or clock. */
static unsigned startup_direct(const struct step *t,unsigned a,unsigned write,uint8_t v) {
    unsigned pc=t->f.pc,op=t->f.opcode,mode=t->startup_latches;
    if (mode==1 || mode==2) {
        unsigned base=mode==1?0xa7cau:0x269au;
        if (a==0x89 && ((pc==base && op==0x53) || (pc==base+3 && op==0x43)))
            return !write || (pc==base?v<16:(v&0xf0)==0x20);
        if (mode==1) {
            /* DIAG-observed TX byte sites and the corresponding TI polls.
             * TI is only a latch here; external completion is optional. */
            if (write && a==0x99 && ((pc==0x9cfe&&op==0xf5) || (pc==0x9d0e&&op==0x75&&v==0x0d) ||
                                      (pc==0xad19&&op==0xf5) || (pc==0xa95e&&op==0x8f))) return 1;
            if (write && ((op==0x75&&((pc==0x94fe&&a==0xb4&&v==0x3c)||(pc==0x9504&&a==0xb7&&v==0xe4)||
                                      (pc==0x6c71&&a==0xa4&&v==0x3c)||(pc==0x6c74&&a==0xa6&&v==0xb4)||(pc==0x6c77&&a==0xa7&&v==0xe4))) ||
                          (op==0xf5&&pc==0x9502&&a==0xb6&&v==0))) return 1;
            if (a==0x97 && ((pc==0x5887&&op==0x85&&!write) ||
                  (write && ((op==0x75&&v==1&&(pc==0x9fe3||pc==0xaa2e||pc==0x6cc7||pc==0x6d30)) ||
                             (op==0xf5&&v==0&&(pc==0x9ff5||pc==0xaa32||pc==0x6cb2||pc==0x6cf4||pc==0x6d23||pc==0x6d3a)) ||
                             (op==0x85&&(pc==0xa005||pc==0xaa34)))))) return 1;
        }
        if (!write && mode==1 && a==0xe6 && ((pc==0xa06b || pc==0xa07b) && op==0xe5)) return 1;
        if (write && mode==1 && op==0xf5 && ((a==0x80 && (pc==0x633c||pc==0x6343)) || (a==0x90&&pc==0x6349) || (a==0xa0&&pc==0x634d))) return 1;
        if (write && op==0x75) {
            if (a==0x8d && ((mode==1 && ((pc==0xa7d8&&v==0xea)||(pc==0xa7dd&&v==0xec))) || (mode==2&&pc==0x26a0&&v==0xec))) return 1;
            if (a==0x98 && v==0x50 && pc==(mode==1?0xa7e0u:0x26a3u)) return 1;
            if (a==0x87 && v==0x80 && pc==(mode==1?0xa7e3u:0x26a6u)) return 1;
        }
    }
    if ((mode==3 || mode==4 || mode==5 || mode==6 || mode==7) && write) {
        if (op==0x75 && ((pc==0xa968&&a==0xe8&&v==2) ||
                          (pc==0xa96b&&a==0x89&&v==0x21) ||
                          (pc==0xa96e&&a==0x8d&&v==0xf2) ||
                          (pc==0xa973&&a==0x98&&v==0x50) ||
                          (pc==0xa976&&a==0x87&&v==0x80))) return 1;
        if (pc==0xa971 && op==0xf5 && a==0x8b && v==0) return 1;
    }
    /* W2 foreground UART observation, separately opted in. No automatic TI. */
    if (mode==4 || mode==5 || mode==6 || mode==7) {
        if (!write && a==0x98 && ((pc==0xdcd9 && op==0xe5) ||
                                    (pc==0xdcde && op==0x53))) return 1;
        if (write && a==0x98 && pc==0xdcde && op==0x53 && v==0x50) return 1;
        if (write && a==0x99 && pc==0xdce1 && op==0x8f && direct_get(&t->s,0x98)==0x50) return 1;
    }
    if (mode==6 || mode==7) {
        if (!write && a==0x98 && ((pc==0xdcef && op==0xe5) ||
                                    (pc==0xdcf4 && op==0x53))) return 1;
        if (write && a==0x98 && pc==0xdcf4 && op==0x53 && v==0x50) return 1;
        if (write && a==0x99 && pc==0xdcf7 && op==0x8f && direct_get(&t->s,0x98)==0x50) return 1;
    }
    /* AB00 bounded dual-pointer copy. Alternate DPTR is used only for the
     * observed read/increment at AB11/AB12. No generic SFR map. */
    if (mode==5 || mode==6 || mode==7) {
        unsigned dps=direct_get(&t->s,0x86);
        if (write && dps==0 &&
            ((pc==0xab08&&op==0x8e&&a==0x85)||(pc==0xab0a&&op==0x8f&&a==0x84)||
             (pc==0xab0c&&op==0x75&&a==0x86&&v==0))) return 1;
        if (a==0x86 && pc==0xab0f && op==0x05 && dps==0)
            return !write || v==1;
        if (a==0x86 && pc==0xab13 && op==0x15 && dps==1)
            return !write || v==0;
    }
    /* Opt-in narrow original W2 reconnect setup: write fixed timer latch
     * literals at exact original sites. This models only SFR byte retention;
     * no TH1 clock, oscillator, baud, scheduler or peripheral side effect.
     * Other reconnect-path writes/reads to 8D remain unmodeled. The
     * already-qualified W2 startup site remains available by inheritance;
     * earlier profiles are not broadened. */
    if (mode==7 && write && op==0x75 && a==0x8d &&
        ((pc==0xdd2c && v==0xf9) || (pc==0xddcb && v==0xf2)))
        return 1;
    /* Reviewed reconnect tail LJMP 002E enters a bounded reset/handoff
     * path. Only the original immediate write at 0031 is modeled here.
     * Vendor E8 semantics, clock effects and reset/power actions unknown. */
    if (mode==7 && write && pc==0x0031 && op==0x75 && a==0xe8 && v==0x03)
        return 1;
    return 0;
}
static unsigned startup_bit(const struct step *t,unsigned b,unsigned v) {
    unsigned pc=t->f.pc,op=t->f.opcode,mode=t->startup_latches;
    if (mode==1 && op==0xc2 && b==0x99 && v==0 &&
        (pc==0x9d03||pc==0x9d14||pc==0xa60a||pc==0xa613||pc==0xa963)) return 1;
    if ((mode==1&&pc==0xa7e6)||(mode==2&&pc==0x26a9))
        return op==0xd2&&b==0x8e&&v==1;
    if (mode==3 || mode==4 || mode==5 || mode==6 || mode==7)
        return (pc==0xa979&&op==0xd2&&b==0x99&&v==1) ||
               (pc==0xa97b&&op==0xd2&&b==0x8e&&v==1) ||
               (pc==0xa97d&&op==0xc2&&b==0x88&&v==0) ||
               (pc==0xa981&&op==0xc2&&b==0x8a&&v==0);
    return 0;
}
static uint8_t rd(struct step *t,unsigned a) {
    if (startup_direct(t,a,0,0)) return direct_get(&t->s,a);
    if (t->service_deferred && a==0xb9) return direct_get(&t->s,a);
    if (t->service_integrity && a==0xfb) return direct_get(&t->s,a);
    if (t->service_queue && (a==0x96 || a==0x9a || a==0x9b)) return direct_get(&t->s,a);
    if (t->service_readback && a==t->service_readback) return direct_get(&t->s,a);
    if (!core_direct(t,a)) { fail(t,EMU_SFR,EMU_SFR_SPACE,a,0); return 0; }
    if (a==0xa8) t->f.ie_access|=1;
    return direct_get(&t->s,a);
}
static void wr(struct step *t,unsigned a,uint8_t v) {
    if (startup_direct(t,a,1,v)) { direct_put(&t->s,a,v);return; }
    if (t->service_event && t->f.opcode==0x75 && ((t->f.pc==0x6e4a && a==0xb3 && v==0x97) ||
                             (t->f.pc==0x6e4d && a==0xb2 && v==0x94) ||
                             (t->f.pc==0x6e50 && a==0xd1 && v==9))) {
        direct_put(&t->s,a,v);return;
    }
    if (t->service_deferred && ((a==0xf5 && (v==4 || v==15)) || (a==0xbb && v==0x50))) {
        direct_put(&t->s,a,v);return;
    }
    if (t->service_gate && (a==0xf2 || a==0xf3 || (a==0x8f && v==3))) {
        direct_put(&t->s,a,v);return;
    }
    if (t->service_integrity && a==0x8f && v==0x10) {
        direct_put(&t->s,a,v);return;
    }
    if (t->taskfile_latch && a==t->taskfile_latch) {
        direct_put(&t->s,a,v);t->f.taskfile_write=(uint8_t)a;t->f.taskfile_value=v;return;
    }
    if (!core_direct(t,a)) { fail(t,EMU_SFR,EMU_SFR_SPACE,a,1); return; }
    if (a==0x86 && v>1) { fail(t,EMU_SFR,EMU_SFR_SPACE,a,1); return; }
    if (a==0xa8) t->f.ie_access|=2;
    direct_put(&t->s,a,v);
}
static unsigned brd(struct step *t,unsigned b) {
    unsigned pc=t->f.pc;
    if (t->startup_latches==1 && t->f.opcode==0x30 &&
        ((b==0x99 && (pc==0x9d00||pc==0x9d11||pc==0xa607||pc==0xa610||pc==0xa960)) ||
         (b==0x81 && pc==0x950a))) return bit_get(&t->s,b);
    return (rd(t,bit_byte(b))>>(b&7))&1;
}
static void bwr(struct step *t,unsigned b,unsigned v) {
    if (startup_bit(t,b,v)) { bit_put(&t->s,b,v);return; }
    unsigned a=bit_byte(b);
    if (!core_direct(t,a)) { fail(t,EMU_SFR,EMU_SFR_SPACE,a,1); return; }
    if (a==0xa8) t->f.ie_access|=3;
    bit_put(&t->s,b,v);
}
/* Phase15 w2_cpu.h: fixed pair hypothesis, NOT a silicon specification. */
static unsigned dp_base(const struct step *t) {
    return 0x82u+((t->profile!=EMU_FLAT || ((t->startup_latches==5 || t->startup_latches==6 || t->startup_latches==7) &&
                    (t->f.pc==0xab11 || t->f.pc==0xab12)))?2u*direct_get(&t->s,0x86):0u);
}
static uint16_t selected_dp(const struct step *t) {
    unsigned a=dp_base(t); return (uint16_t)(direct_get(&t->s,a)|((unsigned)direct_get(&t->s,a+1)<<8));
}
static void selected_put(struct step *t,uint16_t v) {
    unsigned a=dp_base(t); direct_put(&t->s,a,(uint8_t)v); direct_put(&t->s,a+1,(uint8_t)(v>>8));
}
static void relative(struct step *t,uint8_t r) { t->s.pc=(uint16_t)(t->s.pc+(r<128?(int)r:(int)r-256)); }
/* Operand families: immediate, direct, @Ri, Rn. */
static uint8_t source(struct step *t,unsigned n) {
    if (n==4) return next(t);
    if (n==5) { unsigned a=next(t); return rd(t,a); }
    if (n<8) return ri_get(&t->s,n&1);
    return rn_get(&t->s,n&7);
}
static uint8_t logic(unsigned group,uint8_t a,uint8_t b) {
    return group==4 ? (uint8_t)(a|b) : group==5 ? (uint8_t)(a&b) : (uint8_t)(a^b);
}
void emu_init(w1_cpu *s,const uint8_t *bytes,size_t size) {
    if (!s) return;
    memset(s,0,sizeof *s); s->code=bytes; s->code_size=size; direct_put(s,0x81,7);
}
enum emu_reason emu_step_mapped_startup(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred,unsigned service_event,unsigned startup_latches) {
    if (!s || !out || (profile<EMU_FLAT || profile>EMU_PAGE_96_HYPOTHESIS)) return EMU_BAD_ARGUMENT;
    struct step t={0}; t.s=*s; t.f.pc=s->pc; t.profile=profile; t.map=map; t.ie_enabled=ie_enabled; t.taskfile_latch=taskfile_latch==0xaa||taskfile_latch==0xba?taskfile_latch:0; t.service_readback=service_readback==0xab||service_readback==0xbb?service_readback:0; t.service_queue=!!service_queue; t.service_dispatch=t.service_queue && !!service_dispatch; t.service_integrity=t.service_readback && profile==EMU_FLAT && !!service_integrity; t.service_gate=t.service_integrity && !!service_gate; t.service_deferred=t.service_gate && t.service_dispatch && !!service_deferred; t.service_event=t.service_deferred && !!service_event; t.startup_latches=profile==EMU_FLAT && ie_enabled && startup_latches<=7?startup_latches:0;
    if (profile!=EMU_FLAT && direct_get(s,0x86)>1) { fail(&t,EMU_SFR,EMU_SFR_SPACE,0x86,0); goto done; }
    unsigned op=next(&t), lo=op&15, hi=op>>4;
    if (t.f.reason) goto done;
    t.f.opcode=(uint8_t)op; t.f.opcode_valid=1;
    if (t.startup_latches==5 || t.startup_latches==6 || t.startup_latches==7) {
        unsigned dps=direct_get(s,0x86), pc=s->pc;
        unsigned active=(pc==0xab11&&op==0xe0)||(pc==0xab12&&op==0xa3)||(pc==0xab13&&op==0x15);
        if (dps>1 || (dps==1 && !active) ||
            (dps==0 && (pc==0xab11 || pc==0xab12 || pc==0xab13))) {
            fail(&t,EMU_SFR,EMU_SFR_SPACE,0x86,0);goto done;
        }
    }
    uint8_t a=direct_get(s,0xe0), b=0, v=0, off=0;
    unsigned cy=bit_get(s,0xd7), d=0, x=0;
    uint16_t target=0;
#define A(value) direct_put(&t.s,0xe0,(uint8_t)(value))
#define CY(value) bit_put(&t.s,0xd7,(value))
    if ((op&0x1f)==1 || (op&0x1f)==0x11) {
        b=next(&t); target=(uint16_t)((t.s.pc&0xf800)|((op&0xe0)<<3)|b);
        if (op&0x10) push_pc(&t.s,t.s.pc);
        t.s.pc=target;
    } else if ((hi==2 || hi==3 || hi==9) && lo>=4) {
        b=source(&t,lo); alu(&t.s,b,hi==2?0:cy,hi==9);
    } else if (hi>=4 && hi<=6 && lo>=2) {
        if (lo<4) { d=next(&t); b=lo==2?a:next(&t); v=rd(&t,d); wr(&t,d,logic(hi,v,b)); }
        else { b=source(&t,lo); A(logic(hi,a,b)); }
    } else if (hi<=1 && lo>=4) {
        int delta=hi?-1:1;
        if (lo==4) A(a+delta);
        else if (lo==5) { d=next(&t); v=rd(&t,d); wr(&t,d,(uint8_t)(v+delta)); }
        else if (lo<8) ri_put(&t.s,lo&1,(uint8_t)(ri_get(&t.s,lo&1)+delta));
        else rn_put(&t.s,lo&7,(uint8_t)(rn_get(&t.s,lo&7)+delta));
    } else if (hi==7 && lo>=4) {
        if (lo==4) { b=next(&t); A(b); }
        else if (lo==5) { d=next(&t); b=next(&t); wr(&t,d,b); }
        else { b=next(&t); if (lo<8) ri_put(&t.s,lo&1,b); else rn_put(&t.s,lo&7,b); }
    } else if (hi==8 && lo>=5) {
        if (lo==5) { x=next(&t); d=next(&t); b=rd(&t,x); }
        else { d=next(&t); b=lo<8?ri_get(&t.s,lo&1):rn_get(&t.s,lo&7); }
        wr(&t,d,b);
    } else if (hi==10 && lo>=6) {
        d=next(&t); b=rd(&t,d); if (lo<8) ri_put(&t.s,lo&1,b); else rn_put(&t.s,lo&7,b);
    } else if (hi==11 && lo>=4) {
        b=next(&t); off=next(&t);
        v=lo<=5?a:lo<8?ri_get(&t.s,lo&1):rn_get(&t.s,lo&7);
        if (lo==5) b=rd(&t,b);
        CY(v<b); if (v!=b) relative(&t,off);
    } else if (hi==12 && lo>=5) {
        if (lo==5) { d=next(&t); b=rd(&t,d); wr(&t,d,a); }
        else if (lo<8) { b=ri_get(&t.s,lo&1); ri_put(&t.s,lo&1,a); }
        else { b=rn_get(&t.s,lo&7); rn_put(&t.s,lo&7,a); }
        A(b);
    } else if (hi==13 && lo>=8) {
        off=next(&t); b=(uint8_t)(rn_get(&t.s,lo&7)-1); rn_put(&t.s,lo&7,b); if (b) relative(&t,off);
    } else if ((hi==14 || hi==15) && lo>=5) {
        if (lo==5) { d=next(&t); if (hi==14) A(rd(&t,d)); else wr(&t,d,a); }
        else if (lo<8) { if (hi==14) A(ri_get(&t.s,lo&1)); else ri_put(&t.s,lo&1,a); }
        else { if (hi==14) A(rn_get(&t.s,lo&7)); else rn_put(&t.s,lo&7,a); }
    } else switch (op) {
    case 0x00: break;
    case 0x02: case 0x12:
        b=next(&t); v=next(&t); target=(uint16_t)((b<<8)|v);
        if (op==0x12) push_pc(&t.s,t.s.pc);
        t.s.pc=target; break;
    case 0x03: A((a>>1)|(a<<7)); break;
    case 0x13: A((a>>1)|(cy<<7)); CY(a&1); break;
    case 0x23: A((a<<1)|(a>>7)); break;
    case 0x33: A((a<<1)|cy); CY(a>>7); break;
    case 0x10: case 0x20: case 0x30:
        d=next(&t); off=next(&t); x=brd(&t,d);
        if (op==0x10 && x) bwr(&t,d,0);
        if (x!=(op==0x30)) relative(&t,off);
        break;
    case 0x22: t.s.pc=pop_pc(&t.s); break;
    case 0x32: if (irq_active) t.s.pc=pop_pc(&t.s); else fail(&t,EMU_RETI,EMU_NONE,t.f.pc,0); break;
    case 0x40: case 0x50: case 0x60: case 0x70: case 0x80:
        off=next(&t);
        if (op==0x80 || (op==0x40&&cy) || (op==0x50&&!cy) || (op==0x60&&!a) || (op==0x70&&a)) relative(&t,off);
        break;
    case 0x72: case 0x82: case 0xa0: case 0xb0:
        d=next(&t); x=brd(&t,d)^(op>=0xa0);
        CY((op==0x72 || op==0xa0)?(cy|x):(cy&x)); break;
    case 0x73: t.s.pc=(uint16_t)(selected_dp(&t)+a); break;
    case 0x83: A(code(&t,(uint16_t)(t.s.pc+a))); break;
    case 0x84:
        b=direct_get(&t.s,0xf0);
        if (!b) { fail(&t,EMU_DIVZERO,EMU_NONE,t.f.pc,0); break; }
        A(a/b); direct_put(&t.s,0xf0,(uint8_t)(a%b)); CY(0); bit_put(&t.s,0xd2,0); break;
    case 0x90: b=next(&t); v=next(&t); selected_put(&t,(uint16_t)((b<<8)|v)); break;
    case 0x92: d=next(&t); bwr(&t,d,cy); break;
    case 0x93: A(code(&t,(uint16_t)(selected_dp(&t)+a))); break;
    case 0xa2: d=next(&t); CY(brd(&t,d)); break;
    case 0xa3: selected_put(&t,(uint16_t)(selected_dp(&t)+1)); break;
    case 0xa4:
        x=a*direct_get(&t.s,0xf0); A(x); direct_put(&t.s,0xf0,(uint8_t)(x>>8)); CY(0); bit_put(&t.s,0xd2,x>255); break;
    case 0xa5: fail(&t,EMU_RESERVED,EMU_CODE_SPACE,t.f.pc,0); break;
    case 0xb2: d=next(&t); x=brd(&t,d); bwr(&t,d,!x); break;
    case 0xb3: CY(!cy); break;
    case 0xc0:
        d=next(&t); v=(uint8_t)(direct_get(&t.s,0x81)+1); direct_put(&t.s,0x81,v);
        b=rd(&t,d); t.s.iram[v]=b; break;
    case 0xc2: case 0xd2: d=next(&t); bwr(&t,d,op==0xd2); break;
    case 0xc3: CY(0); break;
    case 0xc4: A((a<<4)|(a>>4)); break;
    case 0xd0: d=next(&t); b=pop(&t.s); wr(&t,d,b); break;
    case 0xd3: CY(1); break;
    case 0xd4:
        x=a; if ((x&15)>9 || bit_get(&t.s,0xd6)) x+=6;
        if (x>255) cy=1;
        x&=255; if ((x&0xf0)>0x90 || cy) x+=0x60;
        if (x>255) cy=1;
        A(x); CY(cy); break;
    case 0xd5: d=next(&t); off=next(&t); b=(uint8_t)(rd(&t,d)-1); wr(&t,d,b); if (b) relative(&t,off); break;
    case 0xd6: case 0xd7:
        b=ri_get(&t.s,op&1); ri_put(&t.s,op&1,(uint8_t)((b&0xf0)|(a&15))); A((a&0xf0)|(b&15)); break;
    case 0xe0: case 0xf0:
        target=selected_dp(&t);
        if (op==0xe0) { if (!s->xread || s->xread(s->ctx,target,&b)) fail(&t,EMU_XDATA,EMU_XDATA_SPACE,target,0); else A(b); }
        else if (!s->xwrite || s->xwrite(s->ctx,target,a)) fail(&t,EMU_XDATA,EMU_XDATA_SPACE,target,1);
        break;
    case 0xe2: case 0xe3: case 0xf2: case 0xf3:
        d=page_sfr(profile);
        if (!d) { fail(&t,EMU_PAGE,EMU_XDATA_SPACE,rn_get(&t.s,op&1),op>=0xf0); break; }
        target=(uint16_t)(((unsigned)direct_get(&t.s,d)<<8)|rn_get(&t.s,op&1));
        if (op<0xf0) { if (!s->xread || s->xread(s->ctx,target,&b)) fail(&t,EMU_XDATA,EMU_XDATA_SPACE,target,0); else A(b); }
        else if (!s->xwrite || s->xwrite(s->ctx,target,a)) fail(&t,EMU_XDATA,EMU_XDATA_SPACE,target,1);
        break;
    case 0xe4: A(0); break;
    case 0xf4: A(~a); break;
    default: fail(&t,EMU_RESERVED,EMU_CODE_SPACE,t.f.pc,0); break;
    }
#undef A
#undef CY
    if (!t.f.reason) { parity(&t.s); *s=t.s; }
done:
    if (t.f.reason) { t.f.taskfile_write=0; t.f.taskfile_value=0; }
    *out=t.f; return t.f.reason;
}

enum emu_reason emu_step_mapped_event(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred,unsigned service_event) {
    return emu_step_mapped_startup(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,service_dispatch,service_integrity,service_gate,service_deferred,service_event,0);
}

enum emu_reason emu_step_mapped_deferred(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred) {
    return emu_step_mapped_event(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,service_dispatch,service_integrity,service_gate,service_deferred,0);
}

enum emu_reason emu_step_mapped_gate(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate) {
    return emu_step_mapped_deferred(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,service_dispatch,service_integrity,service_gate,0);
}

enum emu_reason emu_step_mapped_integrity(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity) {
    return emu_step_mapped_gate(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,service_dispatch,service_integrity,0);
}

enum emu_reason emu_step_mapped_dispatch(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch) {
    return emu_step_mapped_integrity(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,service_dispatch,0);
}

enum emu_reason emu_step_mapped_queue(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue) {
    return emu_step_mapped_dispatch(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,service_queue,0);
}

enum emu_reason emu_step_mapped_readback(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback) {
    return emu_step_mapped_queue(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,service_readback,0);
}

enum emu_reason emu_step_mapped_io(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch) {
    return emu_step_mapped_readback(s,out,profile,irq_active,map,ie_enabled,taskfile_latch,0);
}

enum emu_reason emu_step_mapped_ie(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map,unsigned ie_enabled) {
    return emu_step_mapped_io(s,out,profile,irq_active,map,ie_enabled,0);
}

enum emu_reason emu_step_mapped(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active,const uint8_t *map) {
    return emu_step_mapped_ie(s,out,profile,irq_active,map,0);
}

enum emu_reason emu_step_context(w1_cpu *s,struct emu_fault *out,enum emu_profile profile,unsigned irq_active) {
    return emu_step_mapped(s,out,profile,irq_active,NULL);
}

enum emu_reason emu_step_profile(w1_cpu *s,struct emu_fault *out,enum emu_profile profile) { return emu_step_context(s,out,profile,0); }

enum emu_reason emu_step(w1_cpu *s,struct emu_fault *out) { return emu_step_profile(s,out,EMU_FLAT); }
