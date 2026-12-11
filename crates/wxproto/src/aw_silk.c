/*! FFI bridge over the vendored SILK SDK.

One supported encoder profile: mono / 16 kHz / 20 ms packets / complexity 2 with
a 40 kbit/s ceiling, which keeps music and other non-speech input from
collapsing. The caller owns every buffer; the encoder writes into `out` and
reports the length. Encoding accepts at most one 60 second note.
*/
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "SKP_Silk_SDK_API.h"

#define WX_SILK_BIT_RATE 40000
#define WX_SILK_MAX_SAMPLES 960000
#define WX_SILK_FRAME 320

int wx_silk_encode(const int16_t *pcm, int samples, uint8_t *out, int capacity, int *length)
{
    if (!pcm || !out || !length || samples < 1 || samples > WX_SILK_MAX_SAMPLES || capacity < 10) {
        return -1;
    }
    int32_t state_size = 0;
    if (SKP_Silk_SDK_Get_Encoder_Size(&state_size) || state_size < 1 || state_size > 1048576) {
        return -2;
    }
    void *state = calloc(1, state_size);
    if (!state) {
        return -3;
    }
    SKP_SILK_SDK_EncControlStruct control;
    if (SKP_Silk_SDK_InitEncoder(state, &control)) {
        free(state);
        return -4;
    }
    control.API_sampleRate = 16000;
    control.maxInternalSampleRate = 16000;
    control.packetSize = WX_SILK_FRAME;
    control.bitRate = WX_SILK_BIT_RATE;
    control.packetLossPercentage = 0;
    control.complexity = 2;
    control.useInBandFEC = 0;
    control.useDTX = 0;

    /* Hot input clips the analysis window; leave headroom by scaling only peaks
       that would otherwise exceed about -1.5 dBFS. */
    int32_t peak = 0;
    for (int i = 0; i < samples; i++) {
        int v = pcm[i] < 0 ? -pcm[i] : pcm[i];
        if (v > peak) {
            peak = v;
        }
    }
    int64_t gain = 32768;
    if (peak > 28000) {
        gain = (int64_t)28000 * 32768 / peak;
    }

    out[0] = 2;
    memcpy(out + 1, "#!SILK_V3", 9);
    int at = 10;
    for (int pos = 0; pos < samples; pos += WX_SILK_FRAME) {
        int16_t frame[WX_SILK_FRAME] = {0};
        int n = samples - pos;
        if (n > WX_SILK_FRAME) {
            n = WX_SILK_FRAME;
        }
        for (int i = 0; i < n; i++) {
            frame[i] = (int16_t)(((int64_t)pcm[pos + i] * gain) >> 15);
        }
        uint8_t packet[1024];
        int16_t bytes = 1024;
        int status = SKP_Silk_SDK_Encode(state, &control, frame, WX_SILK_FRAME, packet, &bytes);
        if (status || bytes < 1 || bytes > 1024 || capacity - at < 2 + bytes) {
            free(state);
            return -5;
        }
        out[at++] = (uint8_t)bytes;
        out[at++] = (uint8_t)(bytes >> 8);
        memcpy(out + at, packet, bytes);
        at += bytes;
    }
    memset(state, 0, state_size);
    free(state);
    *length = at;
    return 0;
}

int wx_silk_decode(const uint8_t *input, int length, int16_t *pcm, int capacity, int *samples)
{
    if (!input || !pcm || !samples || length < 11 || capacity < WX_SILK_FRAME) {
        return -1;
    }
    int at = 0;
    if (length >= 12 && !memcmp(input + 1, "#!SILK_V3", 9)) {
        at = 10;
    } else if (!memcmp(input, "#!SILK_V3", 9)) {
        at = 9;
    } else {
        return -1;
    }
    int32_t state_size = 0;
    if (SKP_Silk_SDK_Get_Decoder_Size(&state_size) || state_size < 1 || state_size > 1048576) {
        return -2;
    }
    void *state = calloc(1, state_size);
    if (!state) {
        return -3;
    }
    if (SKP_Silk_SDK_InitDecoder(state)) {
        free(state);
        return -4;
    }
    SKP_SILK_SDK_DecControlStruct control = {0};
    control.API_sampleRate = 16000;
    int total = 0;
    int packets = 0;
    while (at < length) {
        if (length - at < 2) {
            free(state);
            return -5;
        }
        int bytes = (int)((uint16_t)input[at] | ((uint16_t)input[at + 1] << 8));
        at += 2;
        if (bytes < 0) {
            break;
        }
        if (bytes > 5120 || bytes > length - at || ++packets > 15000) {
            free(state);
            return -6;
        }
        if (bytes == 0) {
            int16_t output[480];
            int16_t count = 480;
            int status = SKP_Silk_SDK_Decode(state, &control, 1, NULL, 0, output, &count);
            if (status || count < 1 || count > 480 || count > capacity - total) {
                free(state);
                return -7;
            }
            memcpy(pcm + total, output, count * sizeof(int16_t));
            total += count;
            continue;
        }
        int frames = 0;
        do {
            int16_t output[480];
            int16_t count = 480;
            int status = SKP_Silk_SDK_Decode(state, &control, 0, input + at, bytes, output, &count);
            if (status || count < 1 || count > 480 || count > capacity - total || ++frames > 5) {
                free(state);
                return -7;
            }
            memcpy(pcm + total, output, count * sizeof(int16_t));
            total += count;
        } while (control.moreInternalDecoderFrames);
        at += bytes;
    }
    memset(state, 0, state_size);
    free(state);
    if (total < 1) {
        return -8;
    }
    *samples = total;
    return 0;
}
