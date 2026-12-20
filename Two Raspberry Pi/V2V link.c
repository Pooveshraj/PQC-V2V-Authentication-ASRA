/* v2v_link.c - SCA-PQV2V over a real network link between two Raspberry Pi boards.
 *
 * The same protocol and wire format as the simulation module (PQCAuthApp v13, final design):
 *   - static hybrid bootstrap, 3,497 B, signed ONCE per chain with ECDSA P-256 + ML-DSA-65 over
 *     "V2V_BOOTSTRAP:<id>|K0:<hex>|T0:<t0>|CD:<digest>", sent every 2 s as two fragments of 1,749 and
 *     1,748 B, each with an 8-B fragment header (message id 4, index 1, count 1, length 2)
 *   - 68-B follow-ups at 10 Hz: sender id (8-B certificate digest) 8 | timestamp 8 | interval 4 |
 *     disclosed key K_{i-d} 32 | HMAC-SHA-256 tag truncated to 16 B, MAC key derived from K_i
 *   - receiver: reassembly (0.2 s timeout), certificate lookup by digest, both signatures must verify,
 *     verify-once cache of identical bootstraps, freshness (age in [-e, W]), hash-chain safety condition,
 *     buffering until K_i is disclosed, key check against the anchored chain, MAC check
 *   - parameters as in the paper: Delta = 0.1 s, d = 2, W = 1 s, e = 20 ms, bootstrap every 2 s
 * Transport: UDP over the given address (IPv6 link-local on a direct Ethernet cable, or IPv4).
 *
 * Modes
 *   v2v_link keygen  <dir>                         vehicle keys (ECDSA P-256, ML-DSA-65); writes <dir>/vehicle.pub
 *   v2v_link sender  <keydir> <peer> <port> <seconds> <outdir> [attack]
 *   v2v_link receiver <pubfile> <port> <seconds> <outdir>
 * The receiver first estimates the clock offset to the sender (NTP-style exchange, minimum round trip).
 * Build: gcc -O2 -o v2v_link v2v_link.c tesla.c -I<oqs>/include <oqs>/lib/liboqs.a -lcrypto -lpthread -lm
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <math.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include "tesla.h"

#define DELTA 0.1
#define D_DISC 2
#define W_FRESH 1.0
#define E_SYNC 0.02
#define BOOT_EVERY 20            /* ticks: one bootstrap every 2 s at 10 Hz            */
#define REASM_TIMEOUT 0.2
#define MAX_VERIFY_DELAY 1.0
#define REPLAY_DELAY 1.5
#define FRAG_HDR 8
#define CD_LEN 8
#define ECDSA_RAW 64
#define FU_LEN 68
#define TAG_LEN 16
#define SYNC_PORT_OFF 1
/* bootstrap layout (3,497 B) */
#define B_CD 0
#define B_EC 8
#define B_PQ 72                  /* 3,309-B ML-DSA-65 signature                         */
#define B_ID 3381
#define B_TS 3413
#define B_K0 3421
#define B_T0 3453
#define B_IDX 3461
#define B_DK 3465
#define BOOT_LEN 3497
/* follow-up layout (68 B) */
#define F_SID 0
#define F_TS 8
#define F_IDX 16
#define F_DK 20
#define F_TAG 52

static double now_real(void){ struct timespec t; clock_gettime(CLOCK_REALTIME,&t); return t.tv_sec + t.tv_nsec*1e-9; }
static long long now_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (long long)t.tv_sec*1000000000LL+t.tv_nsec; }
static void hexs(const uint8_t* b, int n, char* o){ for(int i=0;i<n;i++) sprintf(o+2*i,"%02x",b[i]); o[2*n]=0; }
static void put_u32(uint8_t* p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static uint32_t get_u32(const uint8_t* p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void sha256(const void* m, size_t l, uint8_t o[32]){ unsigned int L; EVP_Digest(m,l,o,&L,EVP_sha256(),NULL); }
static void die(const char* m){ fprintf(stderr,"error: %s\n",m); exit(1); }

/* ---------- keys ---------- */
typedef struct { EVP_PKEY* ec; uint8_t pq_pk[OQS_SIG_ml_dsa_65_length_public_key]; uint8_t pq_sk[OQS_SIG_ml_dsa_65_length_secret_key];
                 uint8_t cd[CD_LEN]; char id[33]; } Keys;
static void cert_digest(const uint8_t* pk, uint8_t cd[CD_LEN]){ uint8_t h[32]; sha256(pk,OQS_SIG_ml_dsa_65_length_public_key,h); memcpy(cd,h,CD_LEN); }

static int ec_sign_raw(EVP_PKEY* k, const uint8_t* m, size_t ml, uint8_t raw[64]){
    uint8_t der[80]; size_t dl=sizeof der; EVP_MD_CTX* c=EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(c,NULL,EVP_sha256(),NULL,k)==1 && EVP_DigestSign(c,der,&dl,m,ml)==1; EVP_MD_CTX_free(c);
    if(!ok) return 0; const uint8_t* p=der; ECDSA_SIG* s=d2i_ECDSA_SIG(NULL,&p,dl); if(!s) return 0;
    const BIGNUM *r,*ss; ECDSA_SIG_get0(s,&r,&ss); BN_bn2binpad(r,raw,32); BN_bn2binpad(ss,raw+32,32); ECDSA_SIG_free(s); return 1; }
static int ec_verify_raw(EVP_PKEY* k, const uint8_t* m, size_t ml, const uint8_t raw[64]){
    ECDSA_SIG* s=ECDSA_SIG_new(); ECDSA_SIG_set0(s,BN_bin2bn(raw,32,NULL),BN_bin2bn(raw+32,32,NULL));
    uint8_t der[80]; uint8_t* p=der; int dl=i2d_ECDSA_SIG(s,&p); ECDSA_SIG_free(s); if(dl<=0) return 0;
    EVP_MD_CTX* c=EVP_MD_CTX_new(); int ok = EVP_DigestVerifyInit(c,NULL,EVP_sha256(),NULL,k)==1 && EVP_DigestVerify(c,der,dl,m,ml)==1;
    EVP_MD_CTX_free(c); return ok; }

static void keygen(const char* dir){
    Keys k; OQS_SIG* d=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); if(!d) die("ML-DSA-65 unavailable");
    OQS_SIG_keypair(d,k.pq_pk,k.pq_sk); k.ec=EVP_PKEY_Q_keygen(NULL,NULL,"EC","P-256"); if(!k.ec) die("ECDSA keygen");
    char f[512]; FILE* o;
    snprintf(f,sizeof f,"%s/vehicle_ec.pem",dir); o=fopen(f,"w"); PEM_write_PrivateKey(o,k.ec,NULL,NULL,0,NULL,NULL); fclose(o);
    snprintf(f,sizeof f,"%s/vehicle_pq.sk",dir); o=fopen(f,"wb"); fwrite(k.pq_sk,1,sizeof k.pq_sk,o); fwrite(k.pq_pk,1,sizeof k.pq_pk,o); fclose(o);
    /* public "certificate": ML-DSA pk + ECDSA public key (PEM) - stands in for the PKI-distributed certificate */
    snprintf(f,sizeof f,"%s/vehicle.pub",dir); o=fopen(f,"wb"); fwrite(k.pq_pk,1,sizeof k.pq_pk,o); PEM_write_PUBKEY(o,k.ec); fclose(o);
    cert_digest(k.pq_pk,k.cd); char h[17]; hexs(k.cd,CD_LEN,h); printf("keys written to %s, certificate digest %s\n",dir,h);
}
static void load_priv(const char* dir, Keys* k){
    char f[512]; FILE* o;
    snprintf(f,sizeof f,"%s/vehicle_ec.pem",dir); o=fopen(f,"r"); if(!o) die("vehicle_ec.pem missing"); k->ec=PEM_read_PrivateKey(o,NULL,NULL,NULL); fclose(o);
    snprintf(f,sizeof f,"%s/vehicle_pq.sk",dir); o=fopen(f,"rb"); if(!o) die("vehicle_pq.sk missing");
    if(fread(k->pq_sk,1,sizeof k->pq_sk,o)!=sizeof k->pq_sk || fread(k->pq_pk,1,sizeof k->pq_pk,o)!=sizeof k->pq_pk) die("vehicle_pq.sk short"); fclose(o);
    cert_digest(k->pq_pk,k->cd); hexs(k->cd,CD_LEN,k->id);
}
static void load_pub(const char* f, Keys* k){
    FILE* o=fopen(f,"rb"); if(!o) die("vehicle.pub missing");
    if(fread(k->pq_pk,1,sizeof k->pq_pk,o)!=sizeof k->pq_pk) die("vehicle.pub short"); k->ec=PEM_read_PUBKEY(o,NULL,NULL,NULL); fclose(o);
    if(!k->ec) die("vehicle.pub: no ECDSA key"); cert_digest(k->pq_pk,k->cd); hexs(k->cd,CD_LEN,k->id);
}
static size_t challenge(const char* id, const uint8_t k0[32], double t0, const uint8_t cd[CD_LEN], char* out){
    char k0h[65], cdh[17]; hexs(k0,32,k0h); hexs(cd,CD_LEN,cdh);
    return (size_t)sprintf(out,"V2V_BOOTSTRAP:%s|K0:%s|T0:%.6f|CD:%s",id,k0h,t0,cdh); }

/* ---------- sockets ---------- */
static int udp_socket(const char* host, int port, struct sockaddr_storage* peer, socklen_t* plen, int bind_any){
    struct addrinfo h={0},*r; char ps[16]; snprintf(ps,sizeof ps,"%d",port); h.ai_socktype=SOCK_DGRAM;
    if(bind_any){   /* dual-stack IPv6 socket where available, IPv4 otherwise */
        int one=1, rb=4<<20, z=0; int s=socket(AF_INET6,SOCK_DGRAM,0);
        if(s>=0){ struct sockaddr_in6 a; memset(&a,0,sizeof a); a.sin6_family=AF_INET6; a.sin6_addr=in6addr_any; a.sin6_port=htons(port);
            setsockopt(s,IPPROTO_IPV6,IPV6_V6ONLY,&z,sizeof z); setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one); setsockopt(s,SOL_SOCKET,SO_RCVBUF,&rb,sizeof rb);
            if(bind(s,(struct sockaddr*)&a,sizeof a)==0) return s; close(s); }
        s=socket(AF_INET,SOCK_DGRAM,0); struct sockaddr_in a4; memset(&a4,0,sizeof a4); a4.sin_family=AF_INET; a4.sin_addr.s_addr=htonl(INADDR_ANY); a4.sin_port=htons(port);
        setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one); setsockopt(s,SOL_SOCKET,SO_RCVBUF,&rb,sizeof rb);
        if(bind(s,(struct sockaddr*)&a4,sizeof a4)){ perror("bind"); die("bind"); } return s; }
    h.ai_family=AF_UNSPEC; if(getaddrinfo(host,ps,&h,&r)) die("getaddrinfo peer (check the address)");
    int s=socket(r->ai_family,SOCK_DGRAM,0); memcpy(peer,r->ai_addr,r->ai_addrlen); *plen=r->ai_addrlen; freeaddrinfo(r); return s; }

/* ---------- sender ---------- */
static volatile int sync_stop=0; static int sync_sock;
static void* sync_server(void* a){ (void)a; uint8_t b[64]; struct sockaddr_storage f; socklen_t fl;
    while(!sync_stop){ struct pollfd p={sync_sock,POLLIN,0}; if(poll(&p,1,100)<=0) continue; fl=sizeof f;
        ssize_t n=recvfrom(sync_sock,b,sizeof b,0,(struct sockaddr*)&f,&fl); if(n!=16) continue;
        double t=now_real(); memcpy(b+16,&t,8); sendto(sync_sock,b,24,0,(struct sockaddr*)&f,fl); } return NULL; }

static void sleep_until(double t){ for(;;){ double d=t-now_real(); if(d<=0) return; struct timespec s={(time_t)d,(long)((d-(time_t)d)*1e9)}; nanosleep(&s,NULL); } }

static int sk; static struct sockaddr_storage peer; static socklen_t plen; static long long bytes_sent=0, frames_sent=0;
static void send_dgram(const uint8_t* b, size_t n){ if(sendto(sk,b,n,0,(struct sockaddr*)&peer,plen)!=(ssize_t)n) perror("sendto"); bytes_sent+=n; frames_sent++; }
static void send_bootstrap(const uint8_t* boot, uint32_t msgid){
    size_t per=(BOOT_LEN+1)/2; uint8_t f[FRAG_HDR+1800];
    for(int i=0;i<2;i++){ size_t off=i*per, len= i==0? per : BOOT_LEN-per;
        put_u32(f,msgid); f[4]=(uint8_t)i; f[5]=2; f[6]=len>>8; f[7]=len&0xff; memcpy(f+FRAG_HDR,boot+off,len); send_dgram(f,FRAG_HDR+len); } }

static void run_sender(const char* keydir, const char* host, int port, double secs, const char* outdir, int attack){
    Keys k; load_priv(keydir,&k);
    sk=udp_socket(host,port,&peer,&plen,0);
    struct sockaddr_storage sp; socklen_t spl; (void)sp; (void)spl;
    sync_sock=udp_socket(NULL,port+SYNC_PORT_OFF,NULL,NULL,1); pthread_t th; pthread_create(&th,NULL,sync_server,NULL);
    printf("sender %s: waiting 8 s for the receiver's clock-offset exchange ...\n",k.id); fflush(stdout); sleep(8);
    OQS_SIG* d=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    uint32_t nint=(uint32_t)(secs/DELTA)+60; double T0=floor(now_real())+1.0;
    TeslaSender ts; if(!tesla_sender_init(&ts,nint,T0,DELTA,D_DISC)) die("chain");
    /* sign the static bootstrap ONCE */
    char ch[256]; size_t cl=challenge(k.id,tesla_sender_key(&ts,0),T0,k.cd,ch);
    uint8_t boot[BOOT_LEN]; memset(boot,0,sizeof boot); size_t sl=0; long long t0=now_ns();
    if(!ec_sign_raw(k.ec,(uint8_t*)ch,cl,boot+B_EC)) die("ECDSA sign");
    if(OQS_SIG_sign(d,boot+B_PQ,&sl,(uint8_t*)ch,cl,k.pq_sk)!=OQS_SUCCESS || sl!=OQS_SIG_ml_dsa_65_length_signature) die("ML-DSA sign");
    long long sign_ns=now_ns()-t0;
    memcpy(boot+B_CD,k.cd,CD_LEN); memset(boot+B_ID,0,32); memcpy(boot+B_ID,k.id,16); memcpy(boot+B_K0,tesla_sender_key(&ts,0),32); memcpy(boot+B_T0,&T0,8);
    char f[512]; snprintf(f,sizeof f,"%s/sender_log.csv",outdir); FILE* L=fopen(f,"w");
    fprintf(L,"kind,legit,msgid,idx,ts,tag8,t_send\n");
    printf("bootstrap signed once (hybrid sign %.3f ms); sending for %.0f s from T0 = %.3f%s\n",sign_ns/1e6,secs,T0,attack?" WITH ATTACKS":""); fflush(stdout);
    /* attacker state */
    uint8_t cap[FU_LEN]; double cap_due=-1; char cap_tag[17]=""; uint32_t cap_idx=0; double cap_ts=0;
    uint32_t msgid=1; long long nboot=0,nfu=0,nrep=0,ninv=0,nkf=0,nfb=0;
    int ticks=(int)llround(secs/DELTA);
    for(int t=0;t<ticks;t++){
        double tick=T0+t*DELTA+0.01; sleep_until(tick);
        double now=now_real(); uint32_t idx=tesla_interval(now,T0,DELTA); uint32_t didx= idx>D_DISC? idx-D_DISC:0;
        const uint8_t* dkey=tesla_sender_key(&ts,didx); char tg[17];
        if(t%BOOT_EVERY==0){   /* repetition of the static bootstrap: only the unsigned fields change */
            memcpy(boot+B_TS,&now,8); put_u32(boot+B_IDX,idx); memcpy(boot+B_DK,dkey,32);
            send_bootstrap(boot,msgid); fprintf(L,"boot,1,%u,%u,%.6f,,%.6f\n",msgid,idx,now,now); msgid++; nboot++;
        } else {
            uint8_t m[FU_LEN], ab[128], mk[32], tag[32]; memcpy(m+F_SID,k.cd,CD_LEN); memcpy(m+F_TS,&now,8); put_u32(m+F_IDX,idx); memcpy(m+F_DK,dkey,32);
            size_t al=tesla_followup_auth_bytes(k.id,now,idx,dkey,ab); tesla_mac_key(tesla_sender_key(&ts,idx),mk); tesla_mac(mk,ab,al,tag); memcpy(m+F_TAG,tag,TAG_LEN);
            send_dgram(m,FU_LEN); hexs(tag,8,tg); fprintf(L,"fu,1,,%u,%.6f,%s,%.6f\n",idx,now,tg,now); nfu++;
            if(attack && t%10==5 && cap_due<0){ memcpy(cap,m,FU_LEN); cap_due=now+REPLAY_DELAY; strcpy(cap_tag,tg); cap_idx=idx; cap_ts=now; }
        }
        if(!attack) continue;
        if(cap_due>0 && now>=cap_due){   /* replay attacker: byte-identical copy 1.5 s later */
            send_dgram(cap,FU_LEN); fprintf(L,"replay,0,,%u,%.6f,%s,%.6f\n",cap_idx,cap_ts,cap_tag,now_real()); nrep++; cap_due=-1; }
        if(t%10==3){   /* invalid-MAC attacker: fresh message, corrupted tag */
            uint8_t m[FU_LEN], ab[128], mk[32], tag[32]; double tn=now_real(); memcpy(m+F_SID,k.cd,CD_LEN); memcpy(m+F_TS,&tn,8); put_u32(m+F_IDX,idx); memcpy(m+F_DK,dkey,32);
            size_t al=tesla_followup_auth_bytes(k.id,tn,idx,dkey,ab); tesla_mac_key(tesla_sender_key(&ts,idx),mk); tesla_mac(mk,ab,al,tag);
            for(int b=0;b<8;b++) tag[(b*37)%TAG_LEN]^=0xFF; memcpy(m+F_TAG,tag,TAG_LEN);
            send_dgram(m,FU_LEN); hexs(tag,8,tg); fprintf(L,"invalid_mac,0,,%u,%.6f,%s,%.6f\n",idx,tn,tg,tn); ninv++; }
        if(t%10==7 && didx>=1){   /* key-forging attacker: fresh message MACed with an already disclosed key */
            uint8_t m[FU_LEN], ab[128], mk[32], tag[32]; double tn=now_real(); uint32_t fi=didx; const uint8_t* fk=tesla_sender_key(&ts,fi);
            uint32_t fdi= fi>D_DISC? fi-D_DISC:0; const uint8_t* fdk=tesla_sender_key(&ts,fdi);
            memcpy(m+F_SID,k.cd,CD_LEN); memcpy(m+F_TS,&tn,8); put_u32(m+F_IDX,fi); memcpy(m+F_DK,fdk,32);
            size_t al=tesla_followup_auth_bytes(k.id,tn,fi,fdk,ab); tesla_mac_key(fk,mk); tesla_mac(mk,ab,al,tag); memcpy(m+F_TAG,tag,TAG_LEN);
            send_dgram(m,FU_LEN); hexs(tag,8,tg); fprintf(L,"key_forgery,0,,%u,%.6f,%s,%.6f\n",fi,tn,tg,tn); nkf++; }
        if(t%50==25){   /* forged bootstrap for a fake chain: adversary holds only ONE of the two signing keys */
            uint8_t fb[BOOT_LEN]; uint8_t fk0[32]; OQS_randombytes(fk0,32); double ft0=T0+0.5*(t+1);
            char fc[256]; size_t fcl=challenge(k.id,fk0,ft0,k.cd,fc); memcpy(fb,boot,BOOT_LEN);
            memcpy(fb+B_K0,fk0,32); memcpy(fb+B_T0,&ft0,8); double tn=now_real(); memcpy(fb+B_TS,&tn,8);
            int only_ec=(nfb%2==0); size_t s2;
            if(only_ec){ ec_sign_raw(k.ec,(uint8_t*)fc,fcl,fb+B_EC); }                      /* valid ECDSA, stale ML-DSA */
            else { OQS_SIG_sign(d,fb+B_PQ,&s2,(uint8_t*)fc,fcl,k.pq_sk); }                   /* valid ML-DSA, stale ECDSA */
            send_bootstrap(fb,msgid); fprintf(L,"%s,0,%u,%u,%.6f,,%.6f\n",only_ec?"forged_boot_ecdsa_only":"forged_boot_mldsa_only",msgid,idx,tn,tn); msgid++; nfb++; }
    }
    fclose(L);
    printf("sending finished; answering the receiver's final clock check for 20 s ...\n"); fflush(stdout); sleep(20);
    sync_stop=1; pthread_join(th,NULL);
    snprintf(f,sizeof f,"%s/sender_summary.txt",outdir); FILE* S=fopen(f,"w");
    fprintf(S,"sender_id=%s\nT0=%.6f\nseconds=%.1f\nbootstraps=%lld\nfollowups=%lld\nreplays=%lld\ninvalid_mac=%lld\nkey_forgery=%lld\nforged_bootstraps=%lld\n"
              "datagrams=%lld\nbytes=%lld\nhybrid_sign_once_ms=%.3f\nboot_len=%d\nfu_len=%d\n",
            k.id,T0,secs,nboot,nfu,nrep,ninv,nkf,nfb,frames_sent,bytes_sent,sign_ns/1e6,BOOT_LEN,FU_LEN); fclose(S);
    printf("sender done: %lld bootstraps, %lld follow-ups, %lld replays, %lld invalid-MAC, %lld key forgeries, %lld forged bootstraps\n",nboot,nfu,nrep,ninv,nkf,nfb);
    tesla_sender_free(&ts);
}

/* ---------- receiver ---------- */
typedef struct { uint32_t idx; double ts, arrival; uint8_t dk[32], tag[TAG_LEN]; char tag8[17]; } Pend;
#define MAXP 4096
static Pend pend[MAXP]; static int npend=0;
static FILE* RL; static double OFF=0;   /* sender clock = local clock + OFF */
static long long acc=0, rej_stale=0, rej_unsafe=0, rej_mac=0, rej_expired=0, rej_boot=0, boot_ok=0, boot_cached=0, fake_key=0, unanch=0;

static double estimate_offset(const char* host, int port, double* rtt_min, int n){
    struct sockaddr_storage p; socklen_t pl; int s=udp_socket(host,port+SYNC_PORT_OFF,&p,&pl,0);
    double best=1e9, off=0; uint8_t b[64];
    for(int i=0;i<n;i++){ double t1=now_real(); uint64_t seq=i; memcpy(b,&t1,8); memcpy(b+8,&seq,8); sendto(s,b,16,0,(struct sockaddr*)&p,pl);
        struct pollfd q={s,POLLIN,0}; if(poll(&q,1,200)>0 && recv(s,b,sizeof b,0)==24){ double t4=now_real(), ts; double e1; memcpy(&e1,b,8); memcpy(&ts,b+16,8);
            if(e1==t1){ double r=t4-t1; if(r<best){ best=r; off=ts-(t1+t4)/2; } } }
        usleep(20000); }
    close(s); *rtt_min=best; return off; }

static void process_pending(TeslaReceiver* r, const Keys* k, double now){
    int w=0;
    for(int i=0;i<npend;i++){ Pend* p=&pend[i];
        if(r->anchored && p->idx<=r->last_idx){
            long long t0=now_ns(); uint8_t key[32]; memcpy(key,r->last_key,32);
            for(uint32_t j=r->last_idx;j>p->idx;j--){ uint8_t o[32]; tesla_hash_step(key,o); memcpy(key,o,32); }
            uint8_t ab[128], mk[32], tag[32]; size_t al=tesla_followup_auth_bytes(k->id,p->ts,p->idx,p->dk,ab);
            tesla_mac_key(key,mk); tesla_mac(mk,ab,al,tag); int ok=CRYPTO_memcmp(tag,p->tag,TAG_LEN)==0; long long dt=now_ns()-t0;
            fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,%s,%lld\n",p->idx,p->ts,p->tag8,p->arrival,now,ok?"accept":"reject_mac",dt);
            if(ok) acc++; else rej_mac++; continue; }
        if(now-p->arrival>MAX_VERIFY_DELAY){ fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,reject_expired,0\n",p->idx,p->ts,p->tag8,p->arrival,now); rej_expired++; continue; }
        pend[w++]=*p; }
    npend=w; }

typedef struct { uint32_t id; uint8_t buf[BOOT_LEN]; int have[2]; size_t len[2]; double first; int used; } Reasm;

static void run_receiver(const char* pubf, const char* host, int port, double secs, const char* outdir){
    Keys k; load_pub(pubf,&k); OQS_SIG* d=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    int s=udp_socket(NULL,port,NULL,NULL,1);
    double rtt; OFF=estimate_offset(host,port,&rtt,200);
    printf("receiver: certificate %s; clock offset to sender %.3f ms (minimum round trip %.3f ms)\n",k.id,OFF*1e3,rtt*1e3); fflush(stdout);
    char f[512]; snprintf(f,sizeof f,"%s/receiver_log.csv",outdir); RL=fopen(f,"w");
    fprintf(RL,"kind,idx,ts,tag8_or_msgid,arrival,decided,decision,proc_ns\n");
    snprintf(f,sizeof f,"%s/datagrams.csv",outdir); FILE* DG=fopen(f,"w"); fprintf(DG,"arrival,bytes\n");
    TeslaReceiver r; memset(&r,0,sizeof r); uint8_t cache_fp[32]; int cache_ok=0;
    Reasm ra[4]; memset(ra,0,sizeof ra);
    double t_end=now_real()+secs+12; uint8_t b[4096];
    while(now_real()<t_end){
        struct pollfd q={s,POLLIN,0}; int pr=poll(&q,1,5); double now=now_real()+OFF;
        if(pr>0){ ssize_t n=recv(s,b,sizeof b,0); if(n<=0) continue; fprintf(DG,"%.6f,%zd\n",now,n);
            if(n==FU_LEN){
                double ts; memcpy(&ts,b+F_TS,8); uint32_t idx=get_u32(b+F_IDX); char t8[17]; hexs(b+F_TAG,8,t8);
                if(memcmp(b+F_SID,k.cd,CD_LEN)!=0){ fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,reject_unknown_sender,0\n",idx,ts,t8,now,now); continue; }
                if(!r.anchored){ unanch++; fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,reject_unanchored,0\n",idx,ts,t8,now,now); continue; }
                double age=now-ts;
                if(!(age>=-E_SYNC && age<=W_FRESH)){ fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,reject_stale,0\n",idx,ts,t8,now,now); rej_stale++; continue; }
                if(!tesla_receiver_safe(&r,idx,now,E_SYNC)){ fprintf(RL,"fu,%u,%.6f,%s,%.6f,%.6f,reject_unsafe,0\n",idx,ts,t8,now,now); rej_unsafe++; continue; }
                if(npend<MAXP){ Pend* p=&pend[npend++]; p->idx=idx; p->ts=ts; p->arrival=now; memcpy(p->dk,b+F_DK,32); memcpy(p->tag,b+F_TAG,TAG_LEN); strcpy(p->tag8,t8); }
                if(idx>D_DISC){ uint32_t di=idx-D_DISC; if(di>r.last_idx && !tesla_receiver_check_key(&r,b+F_DK,di)) fake_key++; }
                process_pending(&r,&k,now);
            } else if(n>FRAG_HDR){
                uint32_t id=get_u32(b); int fi=b[4], fc=b[5]; size_t len=((size_t)b[6]<<8)|b[7];
                if(fc!=2 || fi>1 || len!=(size_t)n-FRAG_HDR) continue;
                Reasm* R=NULL; for(int i=0;i<4;i++) if(ra[i].used && ra[i].id==id) R=&ra[i];
                if(!R){ for(int i=0;i<4;i++) if(!ra[i].used){ R=&ra[i]; break; } if(!R) R=&ra[0]; memset(R,0,sizeof *R); R->used=1; R->id=id; R->first=now; }
                size_t per=(BOOT_LEN+1)/2; memcpy(R->buf+fi*per,b+FRAG_HDR,len); R->have[fi]=1; R->len[fi]=len;
                if(R->have[0]&&R->have[1]){
                    uint8_t* B=R->buf; R->used=0; double bts; memcpy(&bts,B+B_TS,8); double T0; memcpy(&T0,B+B_T0,8);
                    long long t0=now_ns(); int ok=0, cached=0; const char* why="accept";
                    char ch[256]; size_t cl=challenge(k.id,B+B_K0,T0,B+B_CD,ch);
                    uint8_t fp[32]; { uint8_t tmp[256+ECDSA_RAW+3309]; memcpy(tmp,ch,cl); memcpy(tmp+cl,B+B_EC,ECDSA_RAW+3309); sha256(tmp,cl+ECDSA_RAW+3309,fp); }
                    if(memcmp(B+B_CD,k.cd,CD_LEN)!=0){ why="reject_unknown_cert"; }
                    else if(cache_ok && memcmp(fp,cache_fp,32)==0){ ok=1; cached=1; why="accept_cached"; }
                    else { int e=ec_verify_raw(k.ec,(uint8_t*)ch,cl,B+B_EC); int p=OQS_SIG_verify(d,(uint8_t*)ch,cl,B+B_PQ,OQS_SIG_ml_dsa_65_length_signature,k.pq_pk)==OQS_SUCCESS;
                           ok=e&&p; why= ok?"accept": (!e&&!p?"reject_both_sigs": !e?"reject_ecdsa":"reject_mldsa"); }
                    long long dt=now_ns()-t0; double dec=now_real()+OFF;
                    fprintf(RL,"boot,%u,%.6f,%u,%.6f,%.6f,%s,%lld\n",get_u32(B+B_IDX),bts,id,now,dec,why,dt);
                    if(!ok){ rej_boot++; continue; }
                    if(cached) boot_cached++; else { boot_ok++; memcpy(cache_fp,fp,32); cache_ok=1; }
                    if(!r.anchored || r.t0!=T0) tesla_receiver_anchor(&r,B+B_K0,T0,DELTA,D_DISC);
                    uint32_t bi=get_u32(B+B_IDX); if(bi>D_DISC){ uint32_t di=bi-D_DISC; if(di>r.last_idx && !tesla_receiver_check_key(&r,B+B_DK,di)) fake_key++; }
                    process_pending(&r,&k,dec);
                }
            }
        }
        for(int i=0;i<4;i++) if(ra[i].used && now-ra[i].first>REASM_TIMEOUT){ fprintf(RL,"boot,0,0,%u,%.6f,%.6f,reject_reassembly_timeout,0\n",ra[i].id,ra[i].first,now); ra[i].used=0; }
        process_pending(&r,&k,now);
    }
    double rtt2; double off2=estimate_offset(host,port,&rtt2,50);
    fclose(RL); fclose(DG);
    snprintf(f,sizeof f,"%s/receiver_summary.txt",outdir); FILE* S=fopen(f,"w");
    fprintf(S,"clock_offset_start_ms=%.4f\nrtt_min_start_ms=%.4f\nclock_offset_end_ms=%.4f\nrtt_min_end_ms=%.4f\n"
              "followups_accepted=%lld\nrejected_stale=%lld\nrejected_unsafe=%lld\nrejected_mac=%lld\nrejected_expired=%lld\nrejected_unanchored=%lld\n"
              "bootstraps_verified=%lld\nbootstraps_cached=%lld\nbootstraps_rejected=%lld\nkey_check_failed=%lld\n",
            OFF*1e3,rtt*1e3,off2*1e3,rtt2*1e3,acc,rej_stale,rej_unsafe,rej_mac,rej_expired,unanch,boot_ok,boot_cached,rej_boot,fake_key); fclose(S);
    printf("receiver done: %lld follow-ups accepted; rejected stale %lld, unsafe %lld, MAC %lld, expired %lld; bootstraps verified %lld, cached %lld, rejected %lld\n",
           acc,rej_stale,rej_unsafe,rej_mac,rej_expired,boot_ok,boot_cached,rej_boot);
}

int main(int argc, char** argv){
    if(argc>=2 && !strcmp(argv[1],"version")){ printf("v2v_link 1.0, liboqs %s, %s\n",OQS_version(),OpenSSL_version(0)); return 0; }
    if(argc>=3 && !strcmp(argv[1],"keygen")){ keygen(argv[2]); return 0; }
    if(argc>=7 && !strcmp(argv[1],"sender")){ run_sender(argv[2],argv[3],atoi(argv[4]),atof(argv[5]),argv[6], argc>=8 && !strcmp(argv[7],"attack")); return 0; }
    if(argc>=7 && !strcmp(argv[1],"receiver")){ run_receiver(argv[2],argv[3],atoi(argv[4]),atof(argv[5]),argv[6]); return 0; }
    fprintf(stderr,"usage: v2v_link version | keygen <dir> | sender <keydir> <peer> <port> <seconds> <outdir> [attack] | receiver <pubfile> <sender-addr> <port> <seconds> <outdir>\n");
    return 1;
}
