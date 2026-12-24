/* Shared allocation-free registry event encoder. Only complete TLVs are published. */
#pragma once
#include "edr_event.h"
#include <string.h>

static int EdrAppendRegistryField(unsigned char* out, unsigned long capacity,
                                  unsigned long* used, unsigned short tag,
                                  const void* bytes, unsigned short length)
{
    EDR_TLV_HEADER tlv;
    if (out == NULL || (length != 0 && bytes == NULL) ||
        *used > capacity || capacity - *used < sizeof(tlv) + (unsigned long)length) {
        return 0;
    }
    tlv.tag = tag;
    tlv.len = length;
    memcpy(out + *used, &tlv, sizeof(tlv));
    *used += (unsigned long)sizeof(tlv);
    if (length != 0) {
        memcpy(out + *used, bytes, length);
        *used += length;
    }
    return 1;
}

static unsigned long EdrBuildRegistryPayload(
    EDR_EVENT_HEADER* header, unsigned char* out, unsigned long capacity,
    const void* key, unsigned short keyBytes, unsigned char operation,
    const void* value, unsigned short valueBytes)
{
    unsigned long used = 0;
    /* A partial path would attribute the operation to a different key. If the
       mandatory key cannot fit, publish only the truncation flag. */
    if (keyBytes == 0 || (keyBytes & 1u) != 0 ||
        !EdrAppendRegistryField(out, capacity, &used, EDR_TAG_REG_KEY, key, keyBytes) ||
        (header->type == EDR_EVT_REG_DELETE &&
         !EdrAppendRegistryField(out, capacity, &used, EDR_TAG_REG_OPERATION, &operation, 1)) ||
        (valueBytes & 1u) != 0 ||
        !EdrAppendRegistryField(out, capacity, &used, EDR_TAG_REG_VALUE, value, valueBytes)) {
        header->flags |= EDR_FLAG_TRUNCATED;
    }
    return used;
}
