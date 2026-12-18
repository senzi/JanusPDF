// RTX 4070 High-Speed CUDA AES-256-ECB /Perms Birthday Collision Finder (v2)
// Key optimization: Reverse on-the-fly key schedule (0 local memory, pure registers)
// + all Td/IMC/Sbox/InvSbox tables in __shared__ memory (0 constant-cache serialization).
//
// Searches starting from the final 2 round keys (RK[13], RK[14]) = (w[52..59])
// and inverts the bijective AES-256 key schedule down to RK[0..1] = (w[0..7]) = actual 256-bit key!

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unordered_map>

__constant__ uint8_t d_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

__constant__ uint8_t d_ISBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

__constant__ uint32_t d_TD0[256];
__constant__ uint32_t d_TD1[256];
__constant__ uint32_t d_TD2[256];
__constant__ uint32_t d_TD3[256];
__constant__ uint32_t d_IMC0[256];
__constant__ uint32_t d_IMC1[256];
__constant__ uint32_t d_IMC2[256];
__constant__ uint32_t d_IMC3[256];

static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void init_tables() {
    uint8_t h_isbox[256];
    cudaMemcpyFromSymbol(h_isbox, d_ISBOX, 256);

    uint32_t td0[256], td1[256], td2[256], td3[256];
    uint32_t imc0[256], imc1[256], imc2[256], imc3[256];

    for (int i = 0; i < 256; i++) {
        uint8_t x = (uint8_t)i;
        uint32_t v0 = ((uint32_t)gmul(0x0e, x) << 24) |
                      ((uint32_t)gmul(0x09, x) << 16) |
                      ((uint32_t)gmul(0x0d, x) << 8)  |
                      ((uint32_t)gmul(0x0b, x));
        imc0[i] = v0;
        imc1[i] = (v0 >> 8) | (v0 << 24);
        imc2[i] = (v0 >> 16) | (v0 << 16);
        imc3[i] = (v0 >> 24) | (v0 << 8);

        uint8_t s = h_isbox[i];
        uint32_t t0 = ((uint32_t)gmul(0x0e, s) << 24) |
                      ((uint32_t)gmul(0x09, s) << 16) |
                      ((uint32_t)gmul(0x0d, s) << 8)  |
                      ((uint32_t)gmul(0x0b, s));
        td0[i] = t0;
        td1[i] = (t0 >> 8) | (t0 << 24);
        td2[i] = (t0 >> 16) | (t0 << 16);
        td3[i] = (t0 >> 24) | (t0 << 8);
    }

    cudaMemcpyToSymbol(d_TD0, td0, sizeof(td0));
    cudaMemcpyToSymbol(d_TD1, td1, sizeof(td1));
    cudaMemcpyToSymbol(d_TD2, td2, sizeof(td2));
    cudaMemcpyToSymbol(d_TD3, td3, sizeof(td3));
    cudaMemcpyToSymbol(d_IMC0, imc0, sizeof(imc0));
    cudaMemcpyToSymbol(d_IMC1, imc1, sizeof(imc1));
    cudaMemcpyToSymbol(d_IMC2, imc2, sizeof(imc2));
    cudaMemcpyToSymbol(d_IMC3, imc3, sizeof(imc3));
}

__device__ __forceinline__ uint32_t sub_word(uint32_t w, const uint8_t* sbox) {
    return ((uint32_t)sbox[(w >> 24) & 0xff] << 24) |
           ((uint32_t)sbox[(w >> 16) & 0xff] << 16) |
           ((uint32_t)sbox[(w >> 8)  & 0xff] << 8)  |
           ((uint32_t)sbox[w & 0xff]);
}

__device__ __forceinline__ uint32_t sub_rot_word(uint32_t w, const uint8_t* sbox) {
    return ((uint32_t)sbox[(w >> 16) & 0xff] << 24) |
           ((uint32_t)sbox[(w >> 8)  & 0xff] << 16) |
           ((uint32_t)sbox[w & 0xff]         << 8)  |
           ((uint32_t)sbox[(w >> 24) & 0xff]);
}

#define INV_ROUND(s0, s1, s2, s3, rk0, rk1, rk2, rk3) do { \
    uint32_t _k0 = s_imc0[(rk0)>>24] ^ s_imc1[((rk0)>>16)&0xff] ^ s_imc2[((rk0)>>8)&0xff] ^ s_imc3[(rk0)&0xff]; \
    uint32_t _k1 = s_imc0[(rk1)>>24] ^ s_imc1[((rk1)>>16)&0xff] ^ s_imc2[((rk1)>>8)&0xff] ^ s_imc3[(rk1)&0xff]; \
    uint32_t _k2 = s_imc0[(rk2)>>24] ^ s_imc1[((rk2)>>16)&0xff] ^ s_imc2[((rk2)>>8)&0xff] ^ s_imc3[(rk2)&0xff]; \
    uint32_t _k3 = s_imc0[(rk3)>>24] ^ s_imc1[((rk3)>>16)&0xff] ^ s_imc2[((rk3)>>8)&0xff] ^ s_imc3[(rk3)&0xff]; \
    uint32_t _t0 = s_td0[(s0)>>24] ^ s_td1[((s3)>>16)&0xff] ^ s_td2[((s2)>>8)&0xff] ^ s_td3[(s1)&0xff] ^ _k0; \
    uint32_t _t1 = s_td0[(s1)>>24] ^ s_td1[((s0)>>16)&0xff] ^ s_td2[((s3)>>8)&0xff] ^ s_td3[(s2)&0xff] ^ _k1; \
    uint32_t _t2 = s_td0[(s2)>>24] ^ s_td1[((s1)>>16)&0xff] ^ s_td2[((s0)>>8)&0xff] ^ s_td3[(s3)&0xff] ^ _k2; \
    uint32_t _t3 = s_td0[(s3)>>24] ^ s_td1[((s2)>>16)&0xff] ^ s_td2[((s1)>>8)&0xff] ^ s_td3[(s0)&0xff] ^ _k3; \
    s0 = _t0; s1 = _t1; s2 = _t2; s3 = _t3; \
} while(0)

// Step back 4 words of even round (e.g., from w[b+8..b+11] + w[b+7] -> w[b..b+3])
#define REV_EVEN(h0, h1, h2, h3, l3, rcon) do { \
    h3 ^= h2; \
    h2 ^= h1; \
    h1 ^= h0; \
    h0 ^= sub_rot_word(l3, s_sbox) ^ (rcon); \
} while(0)

// Step back 4 words of odd round (e.g., from w[b+12..b+15] + w[b+11] -> w[b+4..b+7])
#define REV_ODD(l0, l1, l2, l3, h3) do { \
    l3 ^= l2; \
    l2 ^= l1; \
    l1 ^= l0; \
    l0 ^= sub_word(h3, s_sbox); \
} while(0)

struct Hit {
    uint32_t key[8];   // The actual 256-bit AES key (w[0..7])!
    uint32_t perm_u32;
    uint32_t pad;
};

__global__ void search_kernel(uint64_t base_id, uint32_t iters, Hit* hits, uint32_t* hit_count, uint32_t max_hits) {
    __shared__ uint32_t s_td0[256];
    __shared__ uint32_t s_td1[256];
    __shared__ uint32_t s_td2[256];
    __shared__ uint32_t s_td3[256];
    __shared__ uint32_t s_imc0[256];
    __shared__ uint32_t s_imc1[256];
    __shared__ uint32_t s_imc2[256];
    __shared__ uint32_t s_imc3[256];
    __shared__ uint8_t  s_sbox[256];
    __shared__ uint8_t  s_isbox[256];

    for (int i = threadIdx.x; i < 256; i += blockDim.x) {
        s_td0[i]  = d_TD0[i];
        s_td1[i]  = d_TD1[i];
        s_td2[i]  = d_TD2[i];
        s_td3[i]  = d_TD3[i];
        s_imc0[i] = d_IMC0[i];
        s_imc1[i] = d_IMC1[i];
        s_imc2[i] = d_IMC2[i];
        s_imc3[i] = d_IMC3[i];
        s_sbox[i] = d_SBOX[i];
        s_isbox[i]= d_ISBOX[i];
    }
    __syncthreads();

    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t cur_id = base_id + tid;

    for (uint32_t iter = 0; iter < iters; iter++, cur_id += stride) {
        // Initialize RK[14] = (h0..h3) = w[56..59], RK[13] = (l0..l3) = w[52..55]
        uint32_t h0 = 0x9e3779b9u;
        uint32_t h1 = 0x7f4a7c15u;
        uint32_t h2 = (uint32_t)(cur_id >> 32);
        uint32_t h3 = (uint32_t)(cur_id & 0xffffffffu);
        uint32_t l0 = 0u, l1 = 0u, l2 = 0u, l3 = 0u;

        // Decrypt C = 0x00..00 -> initial state = RK[14]
        uint32_t s0 = h0, s1 = h1, s2 = h2, s3 = h3;

        // Round 13 uses l0..l3 (w[52..55])
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x40000000u); // h becomes RK[12] = w[48..51]

        // Round 12 uses h0..h3
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // l becomes RK[11] = w[44..47]

        // Round 11
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x20000000u); // RK[10]

        // Round 10
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // RK[9]

        // Round 9
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x10000000u); // RK[8]

        // Round 8
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // RK[7]

        // Round 7
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x08000000u); // RK[6]

        // Round 6
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // RK[5]

        // Round 5
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x04000000u); // RK[4]

        // Round 4
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // RK[3]

        // Round 3
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x02000000u); // RK[2]

        // Round 2
        INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3);
        REV_ODD(l0, l1, l2, l3, h3);               // RK[1] = w[4..7]

        // Round 1
        INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3);
        REV_EVEN(h0, h1, h2, h3, l3, 0x01000000u); // RK[0] = w[0..3]

        // Final Round 0: P = InvSubBytes(InvShiftRows(s)) ^ RK[0]
        // Column 2 (bytes 8..11) uses h2:
        uint8_t p9  = s_isbox[(s1 >> 16) & 0xff] ^ (uint8_t)((h2 >> 16) & 0xff);
        if (p9 == 0x61) {
            uint8_t p10 = s_isbox[(s0 >> 8) & 0xff] ^ (uint8_t)((h2 >> 8) & 0xff);
            uint8_t p11 = s_isbox[s3 & 0xff]        ^ (uint8_t)(h2 & 0xff);
            if (p10 == 0x64 && p11 == 0x62) {
                uint8_t p0 = s_isbox[(s0 >> 24) & 0xff] ^ (uint8_t)((h0 >> 24) & 0xff);
                // Require PDF Print permission bit (bit 3, mask 0x04) to be 1!
                if ((p0 & 0x04) == 0) continue;
                uint8_t p1 = s_isbox[(s3 >> 16) & 0xff] ^ (uint8_t)((h0 >> 16) & 0xff);
                uint8_t p2 = s_isbox[(s2 >> 8)  & 0xff] ^ (uint8_t)((h0 >> 8)  & 0xff);
                uint8_t p3 = s_isbox[s1 & 0xff]         ^ (uint8_t)(h0 & 0xff);
                uint32_t perm_u32 = (uint32_t)p0 | ((uint32_t)p1 << 8) | ((uint32_t)p2 << 16) | ((uint32_t)p3 << 24);
                uint32_t pos = atomicAdd(hit_count, 1u);
                if (pos < max_hits) {
                    hits[pos].key[0] = h0; hits[pos].key[1] = h1;
                    hits[pos].key[2] = h2; hits[pos].key[3] = h3;
                    hits[pos].key[4] = l0; hits[pos].key[5] = l1;
                    hits[pos].key[6] = l2; hits[pos].key[7] = l3;
                    hits[pos].perm_u32 = perm_u32;
                }
            }
        }
    }
}

__global__ void selftest_kernel(uint32_t* out_key8, uint8_t* out_pt16) {
    __shared__ uint32_t s_td0[256], s_td1[256], s_td2[256], s_td3[256];
    __shared__ uint32_t s_imc0[256], s_imc1[256], s_imc2[256], s_imc3[256];
    __shared__ uint8_t  s_sbox[256], s_isbox[256];
    for (int i = 0; i < 256; i++) {
        s_td0[i]=d_TD0[i]; s_td1[i]=d_TD1[i]; s_td2[i]=d_TD2[i]; s_td3[i]=d_TD3[i];
        s_imc0[i]=d_IMC0[i]; s_imc1[i]=d_IMC1[i]; s_imc2[i]=d_IMC2[i]; s_imc3[i]=d_IMC3[i];
        s_sbox[i]=d_SBOX[i]; s_isbox[i]=d_ISBOX[i];
    }
    uint32_t h0 = 0x13579bdfu, h1 = 0x2468ace0u, h2 = 0u, h3 = 1u;
    uint32_t l0 = 0u, l1 = 0u, l2 = 0u, l3 = 0u;
    uint32_t s0 = h0, s1 = h1, s2 = h2, s3 = h3;
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x40000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x20000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x10000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x08000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x04000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x02000000u);
    INV_ROUND(s0, s1, s2, s3, h0, h1, h2, h3); REV_ODD(l0, l1, l2, l3, h3);
    INV_ROUND(s0, s1, s2, s3, l0, l1, l2, l3); REV_EVEN(h0, h1, h2, h3, l3, 0x01000000u);

    out_key8[0]=h0; out_key8[1]=h1; out_key8[2]=h2; out_key8[3]=h3;
    out_key8[4]=l0; out_key8[5]=l1; out_key8[6]=l2; out_key8[7]=l3;

    out_pt16[0]  = s_isbox[(s0 >> 24) & 0xff] ^ (uint8_t)(h0 >> 24);
    out_pt16[1]  = s_isbox[(s3 >> 16) & 0xff] ^ (uint8_t)(h0 >> 16);
    out_pt16[2]  = s_isbox[(s2 >> 8)  & 0xff] ^ (uint8_t)(h0 >> 8);
    out_pt16[3]  = s_isbox[s1 & 0xff]         ^ (uint8_t)(h0);
    out_pt16[4]  = s_isbox[(s1 >> 24) & 0xff] ^ (uint8_t)(h1 >> 24);
    out_pt16[5]  = s_isbox[(s0 >> 16) & 0xff] ^ (uint8_t)(h1 >> 16);
    out_pt16[6]  = s_isbox[(s3 >> 8)  & 0xff] ^ (uint8_t)(h1 >> 8);
    out_pt16[7]  = s_isbox[s2 & 0xff]         ^ (uint8_t)(h1);
    out_pt16[8]  = s_isbox[(s2 >> 24) & 0xff] ^ (uint8_t)(h2 >> 24);
    out_pt16[9]  = s_isbox[(s1 >> 16) & 0xff] ^ (uint8_t)(h2 >> 16);
    out_pt16[10] = s_isbox[(s0 >> 8)  & 0xff] ^ (uint8_t)(h2 >> 8);
    out_pt16[11] = s_isbox[s3 & 0xff]         ^ (uint8_t)(h2);
    out_pt16[12] = s_isbox[(s3 >> 24) & 0xff] ^ (uint8_t)(h3 >> 24);
    out_pt16[13] = s_isbox[(s2 >> 16) & 0xff] ^ (uint8_t)(h3 >> 16);
    out_pt16[14] = s_isbox[(s1 >> 8)  & 0xff] ^ (uint8_t)(h3 >> 8);
    out_pt16[15] = s_isbox[s0 & 0xff]         ^ (uint8_t)(h3);
}

struct Key256 { uint32_t w[8]; };

static void print_key(const char* label, const uint32_t w[8]) {
    printf("%s = ", label);
    for (int i = 0; i < 8; i++) printf("%08x", w[i]);
    printf("\n");
}

int main(int argc, char** argv) {
    init_tables();

    uint32_t *d_k, h_k[8];
    uint8_t *d_p, h_p[16];
    cudaMalloc(&d_k, 32);
    cudaMalloc(&d_p, 16);
    selftest_kernel<<<1, 1>>>(d_k, d_p);
    cudaMemcpy(h_k, d_k, 32, cudaMemcpyDeviceToHost);
    cudaMemcpy(h_p, d_p, 16, cudaMemcpyDeviceToHost);
    cudaFree(d_k); cudaFree(d_p);
    print_key("SELFTEST_KEY", h_k);
    printf("SELFTEST_PT  = ");
    for (int i = 0; i < 16; i++) printf("%02x", h_p[i]);
    printf("\n");
    fflush(stdout);

    if (argc > 1 && strcmp(argv[1], "--selftest") == 0) return 0;

    const int blocks = 1024;
    const int threads = 256;
    const uint32_t iters = 8192; // 2^31 = 2.147B keys per batch
    const uint64_t batch_size = (uint64_t)blocks * threads * iters;
    const uint32_t max_hits = 4096;

    Hit* d_hits;
    uint32_t* d_hit_count;
    Hit* h_hits = (Hit*)malloc(max_hits * sizeof(Hit));
    cudaMalloc(&d_hits, max_hits * sizeof(Hit));
    cudaMalloc(&d_hit_count, sizeof(uint32_t));

    std::unordered_map<uint32_t, Key256> seen;
    seen.reserve(250000);

    uint64_t base_id = 1;
    uint64_t total_tested = 0;
    clock_t t0 = clock();

    for (int batch = 0; batch < 10000; batch++) {
        cudaMemset(d_hit_count, 0, sizeof(uint32_t));
        search_kernel<<<blocks, threads>>>(base_id, iters, d_hits, d_hit_count, max_hits);
        cudaDeviceSynchronize();

        uint32_t cnt = 0;
        cudaMemcpy(&cnt, d_hit_count, sizeof(uint32_t), cudaMemcpyDeviceToHost);
        if (cnt > max_hits) cnt = max_hits;
        if (cnt > 0) cudaMemcpy(h_hits, d_hits, cnt * sizeof(Hit), cudaMemcpyDeviceToHost);

        for (uint32_t i = 0; i < cnt; i++) {
            uint32_t p = h_hits[i].perm_u32;
            auto it = seen.find(p);
            if (it != seen.end() && memcmp(it->second.w, h_hits[i].key, 32) != 0) {
                double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
                printf("\n!!! COLLISION FOUND in %.2f s (tested %.2f B keys, %zu 'adb' hits) !!!\n",
                       elapsed, (total_tested + batch_size) / 1e9, seen.size());
                print_key("KEY_A", it->second.w);
                print_key("KEY_B", h_hits[i].key);
                printf("PERM_U32 = 0x%08x (signed int32 = %d)\n", p, (int32_t)p);
                fflush(stdout);
                free(h_hits); cudaFree(d_hits); cudaFree(d_hit_count);
                return 0;
            }
            Key256 kv;
            memcpy(kv.w, h_hits[i].key, 32);
            seen[p] = kv;
        }

        base_id += batch_size;
        total_tested += batch_size;
        if ((batch + 1) % 5 == 0) {
            double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
            double rate = (total_tested / 1e9) / (elapsed > 0 ? elapsed : 1e-6);
            printf("[batch %4d] tested %.2f B keys | %.2f B keys/s | 'adb' hits: %zu | elapsed %.1fs\n",
                   batch + 1, total_tested / 1e9, rate, seen.size(), elapsed);
            fflush(stdout);
        }
    }

    free(h_hits); cudaFree(d_hits); cudaFree(d_hit_count);
    return 1;
}
