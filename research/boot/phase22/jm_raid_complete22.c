/* Phase22 A6g: CPU-only completion projections.
 * Reuse the already independently tested 7F25 projection and trace helpers.
 * All memory here is synthetic ordinary RAM, no I/O. */
#include "jm_raid_entry22.c"
static void remove_queue(trace*t,uint8_t*x,uint16_t node){
    uint16_t p=be(x,node+2),n=be(x,node+4);
    putbe(t,x,n+2,p);putbe(t,x,p+4,n);
    if(t->root==node)t->root=n;
}
static void finish_queue(trace*t,uint8_t*x){
    emit(t,x,0xea63,0);emit(t,x,0xfda5,0);emit(t,x,0xec84,0);
    remove_queue(t,x,0xec20);t->ea=1;t->next=0x7fd2;
}
static void pin_projection(trace*t,uint8_t*x,uint8_t port,uint8_t v){
    emit(t,x,0xebc6+port,v);
    emit(t,x,0xfa00+x[0xec86+port],v==1?8:9);
    emit(t,x,0xfa00+x[0xeca4+port],9);
}
static void aux(trace*t,uint8_t*x){
    if(x[0xe7c9])return;
    emit(t,x,0xe7c9,1);insert(t,x,0xe7c2);t->ea=1;
    emit(t,x,0xf99f,0x3f);
}
static trace initial(uint16_t next,uint16_t token,uint16_t root,uint8_t aa,uint8_t sub,uint8_t ea){
    trace t={0};t.next=next;t.token=token;t.root=root;t.aa=aa;t.sub=sub;t.ea=ea;return t;
}
/* 22A6 prefix only; original returns when FE remains zero.
 * No assumed transfer side effects. */
static void read_setup(trace*t,uint8_t*x){
    t->dst=0xd800;
    emit(t,x,0xfc84,3);emit(t,x,0xfc85,4);
    emit(t,x,0xfc84,1);emit(t,x,0xfc85,4);
}
static void flush_setup(trace*t,uint8_t*x){
    t->aa=x[0xfdd6]?0xea:0xe7;
    emit(t,x,0xec83,1);t->token=0xabe1;t->next=0x9b57;
}
/* 75C1 / 9819 / 9B57, latter stops before 7FD2. */
trace jm_completion_chain(uint8_t*x,uint8_t stage,uint16_t token,uint8_t idx,uint8_t port,uint8_t sub,uint16_t root,uint8_t ea,uint8_t aa,uint8_t a6){
    trace t=initial(stage==0?0x75c1:stage==1?0x9819:0x9b57,token,root,aa,sub,ea);
    if(token==0xad99){t.next=0xada7;return t;}
    if(token!=0xadab)return t;
    uint8_t flags=x[0xebc0+idx];
    if(stage==2){
        if(flags&12){emit(&t,x,0xfd81,0);emit(&t,x,0xe788,x[0xe788]|a6);}
        finish_queue(&t,x);return t;
    }
    if(stage==1){flush_setup(&t,x);return t;}
    if(x[0xfdc9]){pin_projection(&t,x,port,9);emit(&t,x,0xfdb3,1);}
    if((x[0xeac5]^x[0xeb77])&128){
        if(!x[0xeb77]&&(flags&64)){
            t.dst=0xd801;emit(&t,x,0xfc84,0);emit(&t,x,0xfc85,2);
            emit(&t,x,0xfd24,1);emit(&t,x,0xfd26,0);emit(&t,x,0xfd28,0);
            emit(&t,x,0xfd2a,x[0xebaa+4*idx]);emit(&t,x,0xfd25,0);
            emit(&t,x,0xfd27,x[0xeba9+4*idx]);emit(&t,x,0xfd29,x[0xeba8+4*idx]);emit(&t,x,0xfd2b,x[0xeba7+4*idx]);
            emit(&t,x,0xfd2c,x[0xfdd6]?0x40:(x[0xeba9+4*idx]|0x40));t.aa=x[0xfdd6]?0x34:0x30;
            emit(&t,x,0xec83,3);t.token=0xabe1;t.next=0x9819;
        }else flush_setup(&t,x);
    }else{
        emit(&t,x,0xeac5,x[0xeac5]^128);taskfile(&t,x);t.token=0xabe1;
    }
    return t;
}
/* 7782 ADAB body, early-return 22A6 synthetic aperture, stop at 7FD2. */
trace jm_second_result(uint8_t*x,uint16_t token,uint8_t port,uint8_t sub,uint16_t root,uint8_t ea,uint8_t aa,uint8_t a6){
    trace t=initial(0x7782,token,root,aa,sub,ea);
    if(token==0xad99){t.next=0xada7;return t;}
    if(token!=0xadab)return t;
    if(x[0xfdc9]){
        if(x[0xeb55]){pin_projection(&t,x,port,7);emit(&t,x,0xfdb4,1);}
        else{emit(&t,x,(x[0xeac5]&128)?0xfd87:0xfd86,1);pin_projection(&t,x,port,8);emit(&t,x,0xfdb2,1);}
    }else read_setup(&t,x);
    if(!x[0xfd58]){
        if(x[0xfd59]||x[0xfd5d]){emit(&t,x,0xfd84,1);aux(&t,x);}
    }else if(!(x[0xeac5]&128)){
        emit(&t,x,0xeac5,x[0xeac5]|128);taskfile(&t,x);t.token=0xabe1;return t;
    }else if(!x[0xeb55]&&x[0xfd86]&&x[0xfd87]){
        pin_projection(&t,x,port,0x81);emit(&t,x,0xfdbe + sub,1);t.ctx=2;
        emit(&t,x,0xfd81,4);emit(&t,x,0xfd82,255);emit(&t,x,0xe788,x[0xe788]|a6);
    }
    finish_queue(&t,x);return t;
}
/* 29E3 ADAB path when descriptor bits1/2 clear, plus common 3090 tail.
 * FB result supplied by fixture, not a modeled integrity engine. */
trace jm_rewrite_tail(uint8_t*x,uint8_t idx,uint8_t sub,uint8_t aa,uint8_t fb,uint8_t direct){
    trace t=initial(0x75c1,0xabe1,0,aa,sub,0);
    uint8_t f=x[0xebc0+idx];
    if(!direct){emit(&t,x,0xfc84,0);emit(&t,x,0xfc85,4);}
    if(f&32)emit(&t,x,0xd816,x[0xeb77]?(x[0xd816]&0xf7):(x[0xd816]|8));
    emit(&t,x,0xfc84,0xfd);emit(&t,x,0xfc85,3);
    for(unsigned i=0;i<4;++i)emit(&t,x,0xd800+i,fb);
    emit(&t,x,0xfc84,3);emit(&t,x,0xfc85,4);
    emit(&t,x,0xeb55,f&1);emit(&t,x,0xebbf,1);emit(&t,x,0xeac5,x[0xeb77]|sub);
    taskfile(&t,x);t.dst=0xd800;return t;
}
