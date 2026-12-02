/* Independent bounded trace projection of Hardkernel .2/.3 W1 function.
 * Synthetic fixed inputs; no MMIO or device calls. Not a target firmware patch. */
#include <stdint.h>
struct action {uint16_t addr;uint8_t value,write;};
int jm_donor_trace(uint8_t new_version,uint8_t count,uint8_t enabled,uint8_t context,
                   uint8_t sample,uint8_t f011,uint8_t f111,uint8_t selection,
                   struct action *out,uint16_t cap){
    uint16_t n=0,i;
    uint8_t idx;
    if(!out) return -1;
#define EMIT(a,v,w) do { if(n>=cap)return -1;out[n++]=(struct action){(uint16_t)(a),(uint8_t)(v),(w)}; }while(0)
#define R(a,v) EMIT(a,v,0)
#define W(a,v) EMIT(a,v,1)
    for(i=0;;i++){
        R(0xf7df,count);
        if(i>=count) break;
        R(0xf780,enabled);
        if(!enabled) continue;
        R(0xf787,selection);W(0xfc16,selection);W(0xfdfe,1);
        idx=(uint8_t)(context|8);W(0xfd1a,idx);
        if(new_version){
            R(0xf011,f011);
            if(!f011){R(0xf111,f111);if(f111){idx=8;W(0xfd1a,idx);}}
            R(0xfd1a,idx);W(0xf600u+idx,context);
            R(0xfd1a,idx);W(0xf610u+idx,sample);
        }else{
            R(0xfd1a,idx);W(0xf600u+idx,context);R(0xfd1a,idx);W(0xf610u+idx,sample);
        }
        R(0xfd1a,idx);W(0xf650u+idx,2);
        R(0xfd1a,idx);W(0xf670u+idx,context);
        R(0xfc16,selection);
    }
#undef R
#undef W
#undef EMIT
    return n;
}
