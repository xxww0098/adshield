#pragma once
#include <stdint.h>

// Swift reports status for the Rust request that installed the observer.
void adshield_ios_vpn_status(uint64_t request, uint8_t state);
