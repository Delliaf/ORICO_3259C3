/* Host-only reconstruction of the RAID Manager's positional SMART merge.
 * No disk I/O, no vendor executable invocation. Input/output arrays in RAM only. */
#include <stdint.h>
#include <stddef.h>
int jm_smart_merge(const uint8_t *a, size_t an,const uint8_t *t,size_t tn,
                   uint8_t *out,size_t on) {
    if(!a||!t||!out||an<362||tn<362||on<360) return -1;
    for(unsigned i=0;i<30;i++){
        unsigned s=2+12*i,d=12*i;
        out[d]=a[s];out[d+1]=a[s+1];out[d+2]=a[s+2];
        out[d+3]=a[s+3];out[d+4]=a[s+4];out[d+5]=t[s+1];
        for(unsigned j=0;j<6;j++)out[d+6+j]=a[s+5+j];
    }
    return 0;
}
/* Stricter policy for future consumers: separately flag mismatched attribute IDs.
 * Do not interpret matching IDs as proof of physical disk identity. */
int jm_smart_ids_agree(const uint8_t *a,size_t an,const uint8_t *t,size_t tn) {
    if(!a||!t||an<362||tn<362)return -1;
    for(unsigned i=0;i<30;i++)if(a[2+12*i]!=t[2+12*i])return 0;
    return 1;
}
