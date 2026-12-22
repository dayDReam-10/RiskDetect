#pragma once

#include <cstddef>
#include <sys/types.h>

bool HasContentTracks();
void TrackContentFd(int fd, const char* type, const char* path);
void ForgetContentFd(int fd);
void ScanContentRead(int fd, const char* operation, const void* data, size_t size);
void FinishContentRead(int fd, const char* operation);
bool ReadMapsSpoof(int fd, void* buffer, size_t count, off64_t offset,
                   bool sequential, ssize_t* result);
bool IsMapsSpoofFd(int fd);
