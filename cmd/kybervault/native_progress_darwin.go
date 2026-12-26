//go:build cgo

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

static void dockProgress(int percent) {
	@autoreleasepool {
		NSDockTile *tile = [NSApp dockTile];
		if (percent < 0) {
			[tile setContentView:nil];
		} else {
			NSImageView *icon = [[[NSImageView alloc] initWithFrame:
				NSMakeRect(0, 0, tile.size.width, tile.size.height)] autorelease];
			icon.image = [NSApp applicationIconImage];
			icon.imageScaling = NSImageScaleProportionallyUpOrDown;
			NSProgressIndicator *bar = [[[NSProgressIndicator alloc] initWithFrame:
				NSMakeRect(8, 6, tile.size.width - 16, 16)] autorelease];
			bar.indeterminate = NO;
			bar.minValue = 0;
			bar.maxValue = 100;
			bar.doubleValue = percent;
			[icon addSubview:bar];
			[tile setContentView:icon];
		}
		[tile display];
	}
}
*/
import "C"

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver"
)

// Called by Fyne on its UI thread. Headless windows have no native context.
func setWindowProgress(window fyne.Window, percent int) {
	if w, ok := window.(driver.NativeWindow); ok {
		w.RunNative(func(ctx any) {
			if native, ok := ctx.(driver.MacWindowContext); ok && native.NSWindow != 0 {
				C.dockProgress(C.int(percent))
			}
		})
	}
}
