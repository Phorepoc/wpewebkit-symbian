// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

// phtrust.h -- the user's changes to the image's certificate authorities (phtrust.cpp), in the form ph_eng_set_trust takes.
#ifndef PHTRUST_H
#define PHTRUST_H

#ifdef __cplusplus
extern "C" {
#endif

/* another number after each change; odd = there are changes; 0 = there is no store to ask */
int phtrust_serial(void);
/* hands the store's answer to `sink` and says which number it belongs to; 0 or a Symbian error */
int phtrust_changes(void (*sink)(void* ctx, const unsigned char* data, int len), void* ctx, int* serial);

#ifdef __cplusplus
}
#endif
#endif
