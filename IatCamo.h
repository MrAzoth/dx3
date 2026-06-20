#pragma once

#include <Windows.h>

VOID IatCamouflage() {
	FILETIME ft = { 0 };
	GetSystemTimeAsFileTime(&ft);
}
