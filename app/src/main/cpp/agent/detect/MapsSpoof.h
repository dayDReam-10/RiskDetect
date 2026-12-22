#pragma once

#include <cstddef>
#include <sys/types.h>

void LoadMapsBaseline();
bool HasMapsBaseline();
size_t ReadMapsBaseline(off64_t offset, void* buffer, size_t count);
