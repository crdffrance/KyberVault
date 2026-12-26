//go:build cgo

package main

/*
#cgo LDFLAGS: -lole32 -luuid
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define COBJMACROS
#include <stdint.h>
#include <windows.h>
#include <shobjidl.h>

// Balance COM on this same thread. If the shell does not expose a taskbar
// the in-window progress indicator remains available.
static void taskbarProgress(uintptr_t handle, int percent) {
	HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
	if (FAILED(init) && init != RPC_E_CHANGED_MODE) return;
	ITaskbarList3 *bar = NULL;
	if (SUCCEEDED(CoCreateInstance(&CLSID_TaskbarList, NULL, CLSCTX_INPROC_SERVER,
			&IID_ITaskbarList3, (void **)&bar))) {
		if (SUCCEEDED(ITaskbarList3_HrInit(bar))) {
			if (percent < 0) {
				ITaskbarList3_SetProgressState(bar, (HWND)handle, TBPF_NOPROGRESS);
			} else {
				ITaskbarList3_SetProgressValue(bar, (HWND)handle, percent, 100);
			}
		}
		ITaskbarList3_Release(bar);
	}
	if (SUCCEEDED(init)) CoUninitialize();
}
*/
import "C"

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver"
)

func setWindowProgress(window fyne.Window, percent int) {
	if w, ok := window.(driver.NativeWindow); ok {
		w.RunNative(func(ctx any) {
			if native, ok := ctx.(driver.WindowsWindowContext); ok && native.HWND != 0 {
				C.taskbarProgress(C.uintptr_t(native.HWND), C.int(percent))
			}
		})
	}
}
