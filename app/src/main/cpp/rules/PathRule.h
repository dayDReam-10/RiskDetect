#pragma once

const char* Classify(const char* path);
const char* ClassifyProperty(const char* name);
const char* ClassifyCommand(const char* command);
const char* ClassifyPort(int port);
bool IsObservationPath(const char* path);
