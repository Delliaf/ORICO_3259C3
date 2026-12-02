#include "w1_cpu.h"
int w1_bank0_step(w1_cpu *s);
int w1_bank1_step(w1_cpu *s);
int w1_step(w1_cpu *s,unsigned bank) {
    if(!s||bank>1)return W1_BAD_BANK;
    return bank?w1_bank1_step(s):w1_bank0_step(s);
}
