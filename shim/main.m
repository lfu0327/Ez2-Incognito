#import <Cocoa/Cocoa.h>
#import <ApplicationServices/ApplicationServices.h>
#import <WebKit/WebKit.h>
#import <CommonCrypto/CommonDigest.h>

extern void ez2_handle_url(const char *url);
extern void ez2_start_auto_record(const char *query);
extern void ez2_stop_auto_record(void);
extern void ez2_start_http_api(void);
extern void ez2_cleanup_session(void);
extern void ez2_show_info(void);
extern int ez2_is_recording(void);
extern int ez2_write_index(const char *dir, const char *content);
extern char *ez2_rec_logs_json(void);
extern void ez2_free_string(char *p);
extern char *ez2_repair_index(const char *txt, int *fixed);
extern int ez2_http_api_failed(void);

static BOOL has_ffmpeg(void);

// v2.9.36 L11: Chrome may be in /Applications or ~/Applications.
static NSString *ez2_chrome_bin(void) {
    NSString *rel = @"Google Chrome.app/Contents/MacOS/Google Chrome";
    for (NSString *d in @[@"/Applications", [@"~/Applications" stringByExpandingTildeInPath]]) {
        NSString *p = [d stringByAppendingPathComponent:rel];
        if ([[NSFileManager defaultManager] fileExistsAtPath:p]) return p;
    }
    return nil;
}

void ez2_get_perm_flags(int *ax, int *sc, int *ch, int *ff) {
    if (ax) *ax = AXIsProcessTrusted() ? 1 : 0;
    if (sc) *sc = CGPreflightScreenCaptureAccess() ? 1 : 0;
    if (ch) *ch = (ez2_chrome_bin() != nil) ? 1 : 0;
    if (ff) *ff = has_ffmpeg() ? 1 : 0;
}

static NSWindow *gRedBoxWin = nil;
static NSWindow *gTargetBoxWin = nil;
static NSWindow *gWizWin = nil;
static WKWebView *gWizWebView = nil;

// v2.9.35 F2: only the recorder's own Chrome (PID from Rust) is activated, measured
// and boxed. The user's everyday Chrome windows are never picked.
extern int ez2_live_chrome_pid(void);

static BOOL ez2_find_recorder_chrome_rect(CGRect *outRect, CGFloat minSize) {
    pid_t pid = (pid_t)ez2_live_chrome_pid();
    if (pid <= 0) return NO;
    CFArrayRef winList = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements, kCGNullWindowID);
    if (!winList) return NO;
    BOOL found = NO;
    CFIndex count = CFArrayGetCount(winList);
    for (CFIndex i = 0; i < count; i++) {
        NSDictionary *info = (__bridge NSDictionary *)CFArrayGetValueAtIndex(winList, i);
        NSNumber *ownerPid = info[(id)kCGWindowOwnerPID];
        NSNumber *layer = info[(id)kCGWindowLayer];
        if (ownerPid && [ownerPid intValue] == pid && [layer intValue] == 0) {
            NSDictionary *b = info[(id)kCGWindowBounds];
            CGRect r = CGRectZero;
            if (b && CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)b, &r)) {
                if (r.size.width > minSize && r.size.height > minSize) {
                    *outRect = r;
                    found = YES;
                    break;
                }
            }
        }
    }
    CFRelease(winList);
    return found;
}

int ez2_get_chrome_bounds(int *ox, int *oy, int *ow, int *oh) {
    pid_t pid = (pid_t)ez2_live_chrome_pid();
    if (pid <= 0) return 0;
    // Activate only the recorder's Chrome on the main thread (no Accessibility needed)
    dispatch_sync(dispatch_get_main_queue(), ^{
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        [app activateWithOptions:NSApplicationActivateIgnoringOtherApps];
    });
    usleep(250000);
    CGRect chromeRect = CGRectZero;
    if (!ez2_find_recorder_chrome_rect(&chromeRect, 300)) return 0;
    if (ox) *ox = (int)chromeRect.origin.x;
    if (oy) *oy = (int)chromeRect.origin.y;
    if (ow) *ow = (int)chromeRect.size.width;
    if (oh) *oh = (int)chromeRect.size.height;
    return 1;
}

// v2.9.35 L9: any text going into evaluateJavaScript is passed as a JSON string
// literal (quotes, backslashes, newlines, U+2028/2029 all escaped).
static NSString *ez2_js_string_literal(NSString *s) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:@[s ?: @""] options:0 error:nil];
    NSString *arr = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
    if (arr.length < 2) return @"\"\"";
    NSString *lit = [arr substringWithRange:NSMakeRange(1, arr.length - 2)];
    return [[lit stringByReplacingOccurrencesOfString:@"\u2028" withString:@"\\u2028"]
                 stringByReplacingOccurrencesOfString:@"\u2029" withString:@"\\u2029"];
}

void ez2_rec_status(const char *msg) {
    if (!msg) return;
    NSString *str = [NSString stringWithUTF8String:msg];
    if (!str) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if ([str containsString:@"真人驗證"]) {
            NSBeep();
        }
        if (!gWizWebView) return;
        NSString *js = [NSString stringWithFormat:@"if(window.onRecStatus)onRecStatus(%@);", ez2_js_string_literal(str)];
        [gWizWebView evaluateJavaScript:js completionHandler:nil];
    });
}

void ez2_show_target_red_box(int x, int y, int w, int h, const char *label, int seconds) {
    NSString *lbl = label ? [NSString stringWithUTF8String:label] : @"✅ 找到標的物";
    dispatch_async(dispatch_get_main_queue(), ^{
        CGFloat mainH = NSScreen.screens.firstObject.frame.size.height;
        CGFloat pad = 8.0;
        CGFloat bx = x - pad;
        CGFloat by = y - pad;
        CGFloat bw = w + pad * 2;
        CGFloat bh = h + pad * 2;
        CGFloat badgeH = 26.0;
        CGFloat totalH = bh + badgeH;
        CGFloat cocoaY = mainH - (by + bh);

        NSRect frame = NSMakeRect(bx, cocoaY, bw, totalH);
        if (gTargetBoxWin) {
            [gTargetBoxWin close];
            gTargetBoxWin = nil;
        }
        NSWindow *win = [[NSWindow alloc] initWithContentRect:frame
                                                    styleMask:NSWindowStyleMaskBorderless
                                                      backing:NSBackingStoreBuffered
                                                        defer:NO];
        [win setOpaque:NO];
        [win setReleasedWhenClosed:NO];
        [win setBackgroundColor:[NSColor clearColor]];
        [win setLevel:NSFloatingWindowLevel + 2];
        [win setIgnoresMouseEvents:YES];
        [win setHasShadow:NO];

        NSView *root = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, bw, totalH)];
        NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, bw, bh)];
        [box setWantsLayer:YES];
        box.layer.borderColor = [NSColor colorWithRed:0.94 green:0.18 blue:0.18 alpha:1.0].CGColor;
        box.layer.borderWidth = 6.0;
        box.layer.cornerRadius = 10.0;
        box.layer.backgroundColor = [NSColor colorWithRed:0.94 green:0.18 blue:0.18 alpha:0.09].CGColor;
        [root addSubview:box];

        NSTextField *tag = [[NSTextField alloc] initWithFrame:NSMakeRect(4, bh + 2, MIN(bw, 240), 22)];
        [tag setStringValue:lbl];
        [tag setEditable:NO];
        [tag setBezeled:NO];
        [tag setDrawsBackground:YES];
        [tag setBackgroundColor:[NSColor colorWithRed:0.94 green:0.18 blue:0.18 alpha:1.0]];
        [tag setTextColor:[NSColor whiteColor]];
        [tag setFont:[NSFont boldSystemFontOfSize:12.5]];
        [tag setWantsLayer:YES];
        tag.layer.cornerRadius = 5.0;
        tag.layer.masksToBounds = YES;
        [root addSubview:tag];

        [win setContentView:root];
        [win orderFrontRegardless];
        gTargetBoxWin = win;

        __block int ticks = 0;
        int maxTicks = seconds * 2;
        [NSTimer scheduledTimerWithTimeInterval:0.35 repeats:YES block:^(NSTimer * _Nonnull timer) {
            ticks++;
            if (gTargetBoxWin != win || ticks >= maxTicks) {
                [timer invalidate];
                if (gTargetBoxWin == win) {
                    [win close];
                    gTargetBoxWin = nil;
                }
                return;
            }
            if (ticks <= 4) {
                [box setAlphaValue:(ticks % 2 == 0) ? 1.0 : 0.25];
            } else {
                [box setAlphaValue:1.0];
            }
        }];
    });
}

static BOOL has_ffmpeg(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    return [fm fileExistsAtPath:@"/opt/homebrew/bin/ffmpeg"] || [fm fileExistsAtPath:@"/usr/local/bin/ffmpeg"];
}

static void run_install_ffmpeg(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *brew = [fm fileExistsAtPath:@"/opt/homebrew/bin/brew"] ? @"/opt/homebrew/bin/brew"
                   : ([fm fileExistsAtPath:@"/usr/local/bin/brew"] ? @"/usr/local/bin/brew" : nil);
    if (brew) {
        NSString *cmd = [NSString stringWithFormat:@"%@ install ffmpeg", brew];
        NSString *osa = [NSString stringWithFormat:@"tell application \"Terminal\" to do script \"%@\"", cmd];
        NSAppleScript *sc = [[NSAppleScript alloc] initWithSource:osa];
        [sc executeAndReturnError:nil];
        [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:@"/System/Applications/Utilities/Terminal.app"]];
    } else {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://brew.sh"]];
    }
}

static void prompt_accessibility_if_needed(void) {
    NSDictionary *opts = @{(__bridge id)kAXTrustedCheckOptionPrompt: @YES};
    AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
}

void ez2_show_incognito_red_box(int seconds) {
    dispatch_async(dispatch_get_main_queue(), ^{
        CGRect chromeRect = CGRectZero;
        if (!ez2_find_recorder_chrome_rect(&chromeRect, 200)) return;

        CGFloat mainH = NSScreen.screens.firstObject.frame.size.height;
        CGFloat boxW = 136.0;
        CGFloat boxH = 44.0;
        CGFloat qx = chromeRect.origin.x + chromeRect.size.width - boxW - 10.0;
        CGFloat qy = chromeRect.origin.y + 35.0;
        CGFloat cocoaY = mainH - (qy + boxH);

        NSRect frame = NSMakeRect(qx, cocoaY, boxW, boxH);
        if (gRedBoxWin) {
            [gRedBoxWin close];
            gRedBoxWin = nil;
        }
        NSWindow *w = [[NSWindow alloc] initWithContentRect:frame
                                                  styleMask:NSWindowStyleMaskBorderless
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        [w setOpaque:NO];
        [w setReleasedWhenClosed:NO];
        [w setBackgroundColor:[NSColor clearColor]];
        [w setLevel:NSFloatingWindowLevel + 1];
        [w setIgnoresMouseEvents:YES];
        [w setHasShadow:NO];

        NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, boxW, boxH)];
        [v setWantsLayer:YES];
        v.layer.borderColor = [NSColor colorWithRed:0.94 green:0.22 blue:0.22 alpha:1.0].CGColor;
        v.layer.borderWidth = 6.0;
        v.layer.cornerRadius = 10.0;
        v.layer.backgroundColor = [NSColor colorWithRed:0.94 green:0.22 blue:0.22 alpha:0.10].CGColor;
        [w setContentView:v];
        [w orderFrontRegardless];
        gRedBoxWin = w;

        __block int ticks = 0;
        int maxTicks = seconds * 2;
        [NSTimer scheduledTimerWithTimeInterval:0.45 repeats:YES block:^(NSTimer * _Nonnull timer) {
            ticks++;
            if (gRedBoxWin != w || ticks >= maxTicks) {
                [timer invalidate];
                if (gRedBoxWin == w) {
                    [w close];
                    gRedBoxWin = nil;
                }
                return;
            }
            BOOL on = (ticks % 2 == 0);
            [v setAlphaValue:on ? 1.0 : 0.15];
        }];
    });
}

@interface AppDelegate : NSObject <NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate, NSWindowDelegate>
@property (nonatomic, assign) BOOL handledURL;
@property (nonatomic, copy) NSString *pendingInitJS;
@property (nonatomic, assign) NSRect savedPreMaxFrame;
@property (nonatomic, assign) BOOL hasSavedPreMaxFrame;
@end


// v2.9.34: SHA-256 of a file (streamed), lowercase hex; nil if unreadable.
static NSString *ez2_sha256_file(NSString *path) {
    NSInputStream *ins = [NSInputStream inputStreamWithFileAtPath:path];
    if (!ins) return nil;
    [ins open];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[65536];
    NSInteger n;
    BOOL ok = YES;
    while ((n = [ins read:buf maxLength:sizeof(buf)]) != 0) {
        if (n < 0) { ok = NO; break; }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    [ins close];
    if (!ok) return nil;
    unsigned char md[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(md, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", md[i]];
    return hex;
}

// v2.9.36 M6: true while "slim" (archive old MP4s) is moving files; recording
// start and other index writes are refused until it finishes.
static volatile BOOL gSlimRunning = NO;

// v2.9.36 M6: read index.json as it is on disk now (repairing rows with raw control
// characters from older versions), so a restore only touches the affected rows.
static NSMutableArray *ez2_read_index_rows(NSString *dir) {
    NSString *path = [dir stringByAppendingPathComponent:@"index.json"];
    NSString *txt = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!txt) return nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:[txt dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingMutableContainers error:nil];
    if (![parsed isKindOfClass:[NSArray class]]) {
        int fixed = 0;
        char *rep = ez2_repair_index([txt UTF8String], &fixed);
        if (rep) {
            NSString *r = [NSString stringWithUTF8String:rep];
            ez2_free_string(rep);
            parsed = r ? [NSJSONSerialization JSONObjectWithData:[r dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingMutableContainers error:nil] : nil;
        }
    }
    return [parsed isKindOfClass:[NSArray class]] ? (NSMutableArray *)parsed : nil;
}

static NSString *ez2_serialize_index_rows(NSArray *rows) {
    NSMutableArray *lines = [NSMutableArray arrayWithCapacity:rows.count];
    for (id r in rows) {
        NSData *d = [NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingWithoutEscapingSlashes error:nil];
        if (!d) return nil;
        [lines addObject:[@"  " stringByAppendingString:[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding]]];
    }
    return lines.count ? [NSString stringWithFormat:@"[\n%@\n]\n", [lines componentsJoinedByString:@",\n"]] : @"[]\n";
}

// v2.9.34: tell the wizard an index write was refused / failed.
static void ez2_notify_index_write(int code, NSString *what) {
    if (!gWizWebView) return;
    NSString *js = [NSString stringWithFormat:@"if(window.onIndexWriteResult)onIndexWriteResult(%d,'%@');", code, what];
    [gWizWebView evaluateJavaScript:js completionHandler:nil];
}

@implementation AppDelegate

- (void)applicationWillFinishLaunching:(NSNotification *)notification {
    NSAppleEventManager *mgr = [NSAppleEventManager sharedAppleEventManager];
    [mgr setEventHandler:self
             andSelector:@selector(handleGetURLEvent:withReplyEvent:)
           forEventClass:kInternetEventClass
              andEventID:kAEGetURL];
}

- (void)handleGetURLEvent:(NSAppleEventDescriptor *)event
           withReplyEvent:(NSAppleEventDescriptor *)replyEvent {
    self.handledURL = YES;
    NSString *urlStr = [[event paramDescriptorForKeyword:keyDirectObject] stringValue];
    if (urlStr != nil) {
        NSString *urlCopy = [urlStr copy];
        if ([[urlCopy lowercaseString] hasPrefix:@"ez2incognito://record?"]) {
            NSString *qstr = [urlCopy substringFromIndex:[@"ez2incognito://record?" length]];
            // v2.9.36 M5: Accessibility is no longer needed (no key typing since v2.9.35).
            // "Set up" now means screen recording is allowed.
            BOOL screenOk = CGPreflightScreenCaptureAccess();
            BOOL authorized = screenOk;
            BOOL chromeOk = (ez2_chrome_bin() != nil);
            if (!chromeOk) {
                NSAlert *al = [[NSAlert alloc] init];
                [al setMessageText:@"缺少相依程式：Google Chrome"];
                [al setInformativeText:@"「Ez2 無痕查看」需要 Google Chrome 才能開啟無痕搜尋與自動錄影。\n\n是否同意立即前往下載並安裝 Google Chrome？"];
                [al addButtonWithTitle:@"同意安裝 Google Chrome"];
                [al addButtonWithTitle:@"稍後再說"];
                if ([al runModal] == NSAlertFirstButtonReturn) {
                    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://www.google.com/chrome/"]];
                }
            }
            NSString *lit = ez2_js_string_literal(qstr);
            // v2.9.35 L10: reuse the open wizard window instead of opening a second one.
            if (gWizWin && gWizWebView) {
                [NSApp activateIgnoringOtherApps:YES];
                [gWizWin makeKeyAndOrderFront:nil];
                NSString *js = [NSString stringWithFormat:@"if(window.openRecordFromQuery)openRecordFromQuery(%@);", lit];
                [gWizWebView evaluateJavaScript:js completionHandler:nil];
                return;
            }
            [self showSetupWizardWindow:authorized screenOk:screenOk expand:YES reason:@"由報告 HTML 帶入自動錄影"];
            // v2.9.36 L5: showSetupWizardWindow already queued the full 7-argument
            // initLaunchState (Chrome, ffmpeg, certificate); only add the record request.
            self.pendingInitJS = [NSString stringWithFormat:@"%@if(window.openRecordFromQuery)openRecordFromQuery(%@);",
                                  self.pendingInitJS ?: @"", lit];
            return;
        }
        // v2.9.35 M4: plain search links no longer type keys, so no Accessibility prompt.
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            const char *cUrl = [urlCopy UTF8String];
            ez2_handle_url(cUrl);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (!gWizWin) [NSApp terminate:nil];
            });
        });
    } else {
        [NSApp terminate:nil];
    }
}

- (void)showSetupWizardWindow:(BOOL)authorized screenOk:(BOOL)screenOk expand:(BOOL)expand reason:(NSString *)reason {
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [NSApp activateIgnoringOtherApps:YES];

    NSString *wizPath = [[NSBundle mainBundle] pathForResource:@"wizard" ofType:@"html"];
    if (!wizPath) {
        [NSApp terminate:nil];
        return;
    }

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    [cfg.userContentController addScriptMessageHandler:self name:@"ez2"];

    NSRect frame = expand ? NSMakeRect(0, 0, 780, 740) : NSMakeRect(0, 0, 520, 175);
    NSWindow *w = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    // v2.9.36 L16: version comes from Info.plist (written from Cargo.toml).
    NSString *bundleVer = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?";
    [w setTitle:[NSString stringWithFormat:@"Ez2 無痕查看 · v%@", bundleVer]];
    [w setContentMinSize:NSMakeSize(520, 175)];
    [w center];
    [w setDelegate:self];

    WKWebView *wv = [[WKWebView alloc] initWithFrame:frame configuration:cfg];
    [wv setNavigationDelegate:self];
    [wv setUIDelegate:self];
    NSURL *fileURL = [NSURL fileURLWithPath:wizPath];
    [wv loadFileURL:fileURL allowingReadAccessToURL:[NSURL fileURLWithPath:NSHomeDirectory()]];

    [w setContentView:wv];
    [w makeKeyAndOrderFront:nil];
    gWizWin = w;
    gWizWebView = wv;

    NSString *cerPath = [[NSBundle mainBundle] pathForResource:@"Ez2LocalSign" ofType:@"cer"];
    BOOL certOk = NO;
    if (cerPath) {
        NSTask *vt = [[NSTask alloc] init];
        [vt setLaunchPath:@"/usr/bin/security"];
        [vt setArguments:@[@"verify-cert", @"-c", cerPath, @"-p", @"codeSign"]];
        [vt setStandardOutput:[NSPipe pipe]];
        [vt setStandardError:[NSPipe pipe]];
        @try { [vt launch]; [vt waitUntilExit]; certOk = ([vt terminationStatus] == 0); } @catch (NSException *e) {}
    }
    self.pendingInitJS = [NSString stringWithFormat:@"if(window.initLaunchState)initLaunchState(%@,%@,'%@',%@,%@,%@,%@);",
                          authorized ? @"true" : @"false",
                          expand ? @"true" : @"false",
                          [reason stringByReplacingOccurrencesOfString:@"'" withString:@"\\'"],
                          screenOk ? @"true" : @"false",
                          (ez2_chrome_bin() != nil) ? @"true" : @"false",
                          has_ffmpeg() ? @"true" : @"false",
                          certOk ? @"true" : @"false"];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    if (self.pendingInitJS) {
        [webView evaluateJavaScript:self.pendingInitJS completionHandler:nil];
        self.pendingInitJS = nil;
    }
}

- (WKWebView *)webView:(WKWebView *)webView createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration forNavigationAction:(WKNavigationAction *)navigationAction windowFeatures:(WKWindowFeatures *)windowFeatures {
    NSURL *u = navigationAction.request.URL;
    if (u && ([u.scheme isEqualToString:@"https"] || [u.scheme isEqualToString:@"http"])) {
        [[NSWorkspace sharedWorkspace] openURL:u];
    }
    return nil;
}

- (void)webView:(WKWebView *)webView runJavaScriptAlertPanelWithMessage:(NSString *)message initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(void))completionHandler {
    NSAlert *al = [[NSAlert alloc] init];
    [al setMessageText:message ?: @""];
    [al addButtonWithTitle:@"確定"];
    [al runModal];
    if (completionHandler) completionHandler();
}

- (void)webView:(WKWebView *)webView runJavaScriptConfirmPanelWithMessage:(NSString *)message initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(BOOL))completionHandler {
    NSAlert *al = [[NSAlert alloc] init];
    [al setMessageText:message ?: @""];
    [al addButtonWithTitle:@"確定"];
    [al addButtonWithTitle:@"取消"];
    BOOL ok = ([al runModal] == NSAlertFirstButtonReturn);
    if (completionHandler) completionHandler(ok);
}

- (void)userContentController:(WKUserContentController *)userContentController
      didReceiveScriptMessage:(WKScriptMessage *)message {
    NSString *body = [message.body isKindOfClass:[NSString class]] ? message.body : @"";
    if ([body isEqualToString:@"openSettings"] || [body isEqualToString:@"openAxSettings"]) {
        // v2.9.36 M5: the main setup step opens Screen Recording. Accessibility is only
        // opened when the user asks for it (openAxSettings, optional / legacy buttons).
        if ([body isEqualToString:@"openAxSettings"]) {
            prompt_accessibility_if_needed();
            [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"]];
        } else {
            CGRequestScreenCaptureAccess();
            [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"]];
        }
        if (gWizWin) {
            NSRect vf = NSScreen.mainScreen.visibleFrame;
            CGFloat dw = 390.0;
            CGFloat dh = MIN(800.0, vf.size.height - 30.0);
            NSRect dockFrame = NSMakeRect(vf.origin.x + vf.size.width - dw - 14.0,
                                          vf.origin.y + (vf.size.height - dh) / 2.0,
                                          dw, dh);
            [gWizWin setLevel:NSFloatingWindowLevel];
            [gWizWin setTitle:@"Ez2 無痕查看 · 懸浮對照"];
            [gWizWin setContentMinSize:NSMakeSize(360, 420)];
            [gWizWin setFrame:dockFrame display:YES animate:YES];
        }
        if (gWizWebView) {
            [gWizWebView evaluateJavaScript:@"if(window.enterDockMode)enterDockMode();" completionHandler:nil];
        }
    } else if ([body isEqualToString:@"reqScreenPerm"]) {
        CGRequestScreenCaptureAccess();
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"]];
    } else if ([body isEqualToString:@"recheckPerms"]) {
        BOOL ax = AXIsProcessTrusted();
        BOOL sc = CGPreflightScreenCaptureAccess();
        BOOL ch = (ez2_chrome_bin() != nil);
        BOOL ff = has_ffmpeg();
        NSString *cerPath = [[NSBundle mainBundle] pathForResource:@"Ez2LocalSign" ofType:@"cer"];
        BOOL certOk = NO;
        if (cerPath) {
            NSTask *vt = [[NSTask alloc] init];
            [vt setLaunchPath:@"/usr/bin/security"];
            [vt setArguments:@[@"verify-cert", @"-c", cerPath, @"-p", @"codeSign"]];
            [vt setStandardOutput:[NSPipe pipe]];
            [vt setStandardError:[NSPipe pipe]];
            @try { [vt launch]; [vt waitUntilExit]; certOk = ([vt terminationStatus] == 0); } @catch (NSException *e) {}
        }
        NSString *js = [NSString stringWithFormat:@"window.gApiFailed=%@;if(window.updatePerms)updatePerms(%@,%@,true,%@,%@,%@);",
                        ez2_http_api_failed() ? @"true" : @"false",
                        ax ? @"true" : @"false", sc ? @"true" : @"false", ch ? @"true" : @"false", ff ? @"true" : @"false", certOk ? @"true" : @"false"];
        if (gWizWebView) [gWizWebView evaluateJavaScript:js completionHandler:nil];
    } else if ([body isEqualToString:@"installTrustCert"]) {
        NSString *cerPath = [[NSBundle mainBundle] pathForResource:@"Ez2LocalSign" ofType:@"cer"];
        if (!cerPath) return;
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            NSString *kc = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Keychains/login.keychain-db"];
            NSTask *at = [[NSTask alloc] init];
            [at setLaunchPath:@"/usr/bin/security"];
            [at setArguments:@[@"add-trusted-cert", @"-r", @"trustRoot", @"-p", @"codeSign", @"-k", kc, cerPath]];
            @try { [at launch]; [at waitUntilExit]; } @catch (NSException *e) {}
            NSTask *vt = [[NSTask alloc] init];
            [vt setLaunchPath:@"/usr/bin/security"];
            [vt setArguments:@[@"verify-cert", @"-c", cerPath, @"-p", @"codeSign"]];
            [vt setStandardOutput:[NSPipe pipe]];
            [vt setStandardError:[NSPipe pipe]];
            BOOL ok = NO;
            @try { [vt launch]; [vt waitUntilExit]; ok = ([vt terminationStatus] == 0); } @catch (NSException *e) {}
            dispatch_async(dispatch_get_main_queue(), ^{
                if (gWizWebView) {
                    NSString *js = [NSString stringWithFormat:@"if(window.onCertChecked)onCertChecked(%@);", ok ? @"true" : @"false"];
                    [gWizWebView evaluateJavaScript:js completionHandler:nil];
                }
            });
        });
    } else if ([body isEqualToString:@"installChrome"]) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://www.google.com/chrome/"]];
    } else if ([body isEqualToString:@"installFfmpeg"]) {
        run_install_ffmpeg();
    } else if ([body hasPrefix:@"startRecord:"]) {
        NSString *qstr = [body substringFromIndex:[@"startRecord:" length]];
        if (gSlimRunning) {
            // v2.9.36 M6: don't start a batch while old MP4s are being archived.
            [gWizWebView evaluateJavaScript:@"if(window.onRecStatus)onRecStatus('ERR:正在把舊影片搬到 _archive/，請等完成後再開始錄影');" completionHandler:nil];
            return;
        }
        ez2_start_auto_record([qstr UTF8String]);
    } else if ([body isEqualToString:@"stopRecord"]) {
        ez2_stop_auto_record();
    } else if ([body isEqualToString:@"getDevLogs"]) {
        // v2.9.35 M7: logs reach the wizard through the app, not the HTTP API.
        char *c = ez2_rec_logs_json();
        NSString *json = c ? [NSString stringWithUTF8String:c] : nil;
        if (c) ez2_free_string(c);
        if (!json) json = @"null";
        json = [[json stringByReplacingOccurrencesOfString:@"\u2028" withString:@"\\u2028"]
                      stringByReplacingOccurrencesOfString:@"\u2029" withString:@"\\u2029"];
        NSString *js = [NSString stringWithFormat:@"if(window.onDevLogs)onDevLogs(%@);", json];
        if (gWizWebView) [gWizWebView evaluateJavaScript:js completionHandler:nil];
    } else if ([body hasPrefix:@"loadIndex:"] || [body hasPrefix:@"loadIndexAuto:"]) {
        // v2.9.36 M7: read + file checks run off the main thread; an automatic
        // reload (window focus, batch progress) is skipped when index.json has not
        // changed since the last load. H1: rows with raw control characters written
        // by older versions are repaired in memory so the list still opens.
        BOOL autoLoad = [body hasPrefix:@"loadIndexAuto:"];
        NSString *rawDir = [body substringFromIndex:(autoLoad ? [@"loadIndexAuto:" length] : [@"loadIndex:" length])];
        NSString *dir = [rawDir stringByExpandingTildeInPath];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            static NSString *sLastSig = nil;
            static NSObject *sSigLock = nil;
            static dispatch_once_t once;
            dispatch_once(&once, ^{ sSigLock = [NSObject new]; });
            NSString *idxPath = [dir stringByAppendingPathComponent:@"index.json"];
            NSFileManager *fm = [NSFileManager defaultManager];
            NSDictionary *attr = [fm attributesOfItemAtPath:idxPath error:nil];
            NSString *sig = [NSString stringWithFormat:@"%@|%.3f|%llu", dir,
                             [attr.fileModificationDate timeIntervalSince1970], attr.fileSize];
            @synchronized (sSigLock) {
                if (autoLoad && sLastSig && [sLastSig isEqualToString:sig]) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (gWizWebView) [gWizWebView evaluateJavaScript:@"if(window.onIndexUnchanged)onIndexUnchanged();" completionHandler:nil];
                    });
                    return;
                }
            }
            NSData *data = [NSData dataWithContentsOfFile:idxPath];
            NSData *outData = data;
            int repaired = 0;
            if (data) {
                id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if (!obj) {
                    NSString *txt = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                    if (txt) {
                        char *fixedC = ez2_repair_index([txt UTF8String], &repaired);
                        if (fixedC) {
                            NSData *fd = [[NSString stringWithUTF8String:fixedC] dataUsingEncoding:NSUTF8StringEncoding];
                            ez2_free_string(fixedC);
                            id obj2 = fd ? [NSJSONSerialization JSONObjectWithData:fd options:0 error:nil] : nil;
                            if (obj2) { obj = obj2; outData = fd; } else { repaired = 0; }
                        }
                    }
                }
                if ([obj isKindOfClass:[NSArray class]]) {
                    NSMutableArray *enriched = [NSMutableArray arrayWithCapacity:[(NSArray *)obj count]];
                    for (id item in (NSArray *)obj) {
                        if (![item isKindOfClass:[NSDictionary class]]) continue;
                        NSMutableDictionary *d = [item mutableCopy];
                        NSMutableArray *miss = [NSMutableArray array];
                        NSString *f = [d[@"f"] isKindOfClass:[NSString class]] ? d[@"f"] : @"";
                        NSString *cov = [d[@"cover"] isKindOfClass:[NSString class]] ? d[@"cover"] : @"";
                        NSString *full = [d[@"full"] isKindOfClass:[NSString class]] ? d[@"full"] : @"";
                        if (f.length > 0 && ![fm fileExistsAtPath:[dir stringByAppendingPathComponent:[f stringByAppendingString:@".mp4"]]]) {
                            [miss addObject:[f stringByAppendingString:@".mp4"]];
                        }
                        if (cov.length > 0 && ![fm fileExistsAtPath:[dir stringByAppendingPathComponent:cov]]) {
                            [miss addObject:cov];
                        }
                        if (full.length > 0 && ![fm fileExistsAtPath:[dir stringByAppendingPathComponent:full]]) {
                            [miss addObject:full];
                        }
                        d[@"_missing"] = @(miss.count > 0);
                        d[@"_missingFiles"] = miss;
                        [enriched addObject:d];
                    }
                    NSData *ser = [NSJSONSerialization dataWithJSONObject:enriched options:0 error:nil];
                    if (ser) outData = ser;
                }
            }
            @synchronized (sSigLock) { sLastSig = sig; }
            NSString *b64 = outData ? [outData base64EncodedStringWithOptions:0] : @"W10=";
            NSString *dirB64 = [[dir dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
            NSString *js = [NSString stringWithFormat:@"if(window.onIndexLoaded)onIndexLoaded('%@','%@',%d);", b64, dirB64, repaired];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (gWizWebView) [gWizWebView evaluateJavaScript:js completionHandler:nil];
            });
        });
    } else if ([body hasPrefix:@"revealFile:"]) {
        NSString *payload = [body substringFromIndex:[@"revealFile:" length]];
        NSRange nl = [payload rangeOfString:@"\n"];
        if (nl.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:nl.location] stringByExpandingTildeInPath];
            NSString *fname = [payload substringFromIndex:nl.location + 1];
            NSString *fullPath = [dir stringByAppendingPathComponent:fname];
            if (fname.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:fullPath]) {
                [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:fullPath]]];
            } else if ([[NSFileManager defaultManager] fileExistsAtPath:dir]) {
                [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:dir]];
            }
        }
    } else if ([body hasPrefix:@"saveIndex:"]) {
        NSString *payload = [body substringFromIndex:[@"saveIndex:" length]];
        NSRange sep = [payload rangeOfString:@"\n"];
        if (sep.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:sep.location] stringByExpandingTildeInPath];
            NSString *jsonStr = [payload substringFromIndex:sep.location + 1];
            // v2.9.34: shared lock with the recorder, refused while recording,
            // backup to _backup/ + atomic rename (all inside Rust).
            int rc = ez2_write_index([dir UTF8String], [jsonStr UTF8String]);
            ez2_notify_index_write(rc, @"save");
        }
    } else if ([body hasPrefix:@"exportZip:"]) {
        NSString *payload = [body substringFromIndex:[@"exportZip:" length]];
        NSRange nl1 = [payload rangeOfString:@"\n"];
        if (nl1.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:nl1.location] stringByExpandingTildeInPath];
            NSString *rest = [payload substringFromIndex:nl1.location + 1];
            NSRange nl2 = [rest rangeOfString:@"\n"];
            if (nl2.location != NSNotFound) {
                NSString *filesJson = [rest substringToIndex:nl2.location];
                NSString *html = [rest substringFromIndex:nl2.location + 1];
                // v2.9.35 M10: copy/hash/zip off the main thread so the window never freezes.
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                NSData *fData = [filesJson dataUsingEncoding:NSUTF8StringEncoding];
                id fParsed = [NSJSONSerialization JSONObjectWithData:fData options:0 error:nil];
                // v2.9.36 L9: {"files":[...],"expect":{"rel":"sha256 recorded at capture"}}
                // (a plain array from older pages still works).
                NSArray *files = nil;
                NSDictionary *expect = nil;
                if ([fParsed isKindOfClass:[NSArray class]]) files = fParsed;
                else if ([fParsed isKindOfClass:[NSDictionary class]]) {
                    if ([fParsed[@"files"] isKindOfClass:[NSArray class]]) files = fParsed[@"files"];
                    if ([fParsed[@"expect"] isKindOfClass:[NSDictionary class]]) expect = fParsed[@"expect"];
                }
                NSFileManager *fm = [NSFileManager defaultManager];
                void (^fail)(NSString *) = ^(NSString *why) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (gWizWebView) {
                            NSString *js = [NSString stringWithFormat:@"if(window.onZipExported)onZipExported(null,%@);", ez2_js_string_literal(why)];
                            [gWizWebView evaluateJavaScript:js completionHandler:nil];
                        }
                    });
                };
                // v2.9.36 L9: the files are copied once to a temp folder and once into the
                // zip, so check both disks have room for about that much first.
                {
                    unsigned long long need = [html lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
                    for (id fn in files ?: @[]) {
                        if (![fn isKindOfClass:[NSString class]]) continue;
                        need += [[fm attributesOfItemAtPath:[dir stringByAppendingPathComponent:fn] error:nil] fileSize];
                    }
                    need += 50ULL * 1024 * 1024;   // margin
                    unsigned long long freeTmp = [[[fm attributesOfFileSystemForPath:NSTemporaryDirectory() error:nil] objectForKey:NSFileSystemFreeSize] unsignedLongLongValue];
                    unsigned long long freeDst = [[[fm attributesOfFileSystemForPath:dir error:nil] objectForKey:NSFileSystemFreeSize] unsignedLongLongValue];
                    if ((freeTmp && freeTmp < need) || (freeDst && freeDst < need)) {
                        fail([NSString stringWithFormat:@"磁碟空間不足：打包約需 %llu MB，可用空間不夠。請清出空間後再試。", need / (1024 * 1024)]);
                        return;
                    }
                }
                NSDateFormatter *df = [[NSDateFormatter alloc] init];
                [df setDateFormat:@"yyyyMMdd-HHmmss"];
                NSString *stamp = [df stringFromDate:[NSDate date]];
                NSString *pkgName = [NSString stringWithFormat:@"ez2-client-report-%@", stamp];
                NSString *stageParent = [NSTemporaryDirectory() stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
                NSString *stageDir = [stageParent stringByAppendingPathComponent:pkgName];
                [fm createDirectoryAtPath:stageDir withIntermediateDirectories:YES attributes:nil error:nil];
                [html writeToFile:[stageDir stringByAppendingPathComponent:@"index.html"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
                if ([files isKindOfClass:[NSArray class]]) {
                    for (id fn in files) {
                        if (![fn isKindOfClass:[NSString class]] || [(NSString *)fn length] == 0) continue;
                        // v2.9.35 L7: only plain relative paths inside the folder (no /abs, no ..).
                        NSString *rel = (NSString *)fn;
                        if ([rel isAbsolutePath] || [[rel pathComponents] containsObject:@".."]) continue;
                        NSString *src = [dir stringByAppendingPathComponent:rel];
                        if ([fm fileExistsAtPath:src]) {
                            NSString *dst = [stageDir stringByAppendingPathComponent:rel];
                            [fm createDirectoryAtPath:[dst stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
                            [fm copyItemAtPath:src toPath:dst error:nil];
                        }
                    }
                }
                // v2.9.34 P2-14b: manifest.json with SHA-256 of every packaged file.
                NSUInteger mismatch = 0;
                {
                    NSMutableArray *mf = [NSMutableArray array];
                    NSDirectoryEnumerator *en = [fm enumeratorAtPath:stageDir];
                    NSString *rel;
                    while ((rel = [en nextObject])) {
                        NSString *absPath = [stageDir stringByAppendingPathComponent:rel];
                        BOOL isDir = NO;
                        if (![fm fileExistsAtPath:absPath isDirectory:&isDir] || isDir) continue;
                        NSString *h = ez2_sha256_file(absPath);
                        NSDictionary *at = [fm attributesOfItemAtPath:absPath error:nil];
                        NSMutableDictionary *item = [@{@"file": rel, @"bytes": @([at fileSize]), @"sha256": (h ?: @"")} mutableCopy];
                        // v2.9.36 L9: compare with the hash written when it was recorded.
                        NSString *want = [expect[rel] isKindOfClass:[NSString class]] ? expect[rel] : nil;
                        if (want.length) {
                            item[@"recorded_sha256"] = want;
                            BOOL ok = h && [[h lowercaseString] isEqualToString:[want lowercaseString]];
                            item[@"matches_recording"] = @(ok);
                            if (!ok) mismatch++;
                        }
                        [mf addObject:item];
                    }
                    NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"";
                    NSISO8601DateFormatter *iso = [[NSISO8601DateFormatter alloc] init];
                    NSDictionary *manifest = @{@"generator": [@"Ez2 無痕查看 " stringByAppendingString:ver],
                                               @"created_at": [iso stringFromDate:[NSDate date]],
                                               @"algorithm": @"SHA-256",
                                               @"files_changed_since_recording": @(mismatch),
                                               @"files": mf};
                    NSData *mj = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:nil];
                    if (mj) [mj writeToFile:[stageDir stringByAppendingPathComponent:@"manifest.json"] atomically:YES];
                }
                [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *zipName = [pkgName stringByAppendingString:@".zip"];
                NSString *zipPath = [dir stringByAppendingPathComponent:zipName];
                [fm removeItemAtPath:zipPath error:nil];
                NSTask *t = [[NSTask alloc] init];
                [t setLaunchPath:@"/usr/bin/ditto"];
                [t setArguments:@[@"-c", @"-k", @"--keepParent", stageDir, zipPath]];
                int zrc = -1;
                @try { [t launch]; [t waitUntilExit]; zrc = [t terminationStatus]; } @catch (NSException *e) {}
                [fm removeItemAtPath:stageParent error:nil];
                BOOL made = (zrc == 0) && [fm fileExistsAtPath:zipPath];
                if (!made) {
                    [fm removeItemAtPath:zipPath error:nil];
                    fail([NSString stringWithFormat:@"ZIP 打包失敗（ditto 結束代碼 %d），沒有產生交付包。", zrc]);
                    return;
                }
                dispatch_async(dispatch_get_main_queue(), ^{
                    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:zipPath]]];
                    if (gWizWebView) {
                        NSString *js = [NSString stringWithFormat:@"if(window.onZipExported)onZipExported(%@,null,%lu);", ez2_js_string_literal(zipName), (unsigned long)mismatch];
                        [gWizWebView evaluateJavaScript:js completionHandler:nil];
                    }
                });
                });
            }
        }
    } else if ([body hasPrefix:@"exportResults:"]) {
        NSString *payload = [body substringFromIndex:[@"exportResults:" length]];
        NSRange sep = [payload rangeOfString:@"\n"];
        if (sep.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:sep.location] stringByExpandingTildeInPath];
            NSString *html = [payload substringFromIndex:sep.location + 1];
            NSString *outPath = [dir stringByAppendingPathComponent:@"results.html"];
            [html writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:outPath]];
        }
    } else if ([body hasPrefix:@"saveCsv:"]) {
        NSString *payload = [body substringFromIndex:[@"saveCsv:" length]];
        NSRange sep = [payload rangeOfString:@"\n"];
        if (sep.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:sep.location] stringByExpandingTildeInPath];
            NSString *csv = [payload substringFromIndex:sep.location + 1];
            NSString *outPath = [dir stringByAppendingPathComponent:@"seo-geo-results.csv"];
            [csv writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:outPath]]];
        }
    } else if ([body isEqualToString:@"resize:dock-collapsed"]) {
        if (gWizWin) {
            NSRect f = gWizWin.frame;
            CGFloat nw = 390.0, nh = 155.0;
            NSRect nf = NSMakeRect(f.origin.x, f.origin.y + (f.size.height - nh), nw, nh);
            [gWizWin setFrame:nf display:YES animate:YES];
        }
    } else if ([body isEqualToString:@"resize:dock-expanded"]) {
        if (gWizWin) {
            NSRect vf = NSScreen.mainScreen.visibleFrame;
            NSRect f = gWizWin.frame;
            CGFloat nw = 390.0, nh = MIN(800.0, vf.size.height - 30.0);
            CGFloat ny = MAX(vf.origin.y + 10.0, f.origin.y + (f.size.height - nh));
            NSRect nf = NSMakeRect(f.origin.x, ny, nw, nh);
            [gWizWin setFrame:nf display:YES animate:YES];
        }
    } else if ([body isEqualToString:@"resize:collapsed"]) {
        if (gWizWin) {
            NSRect f = gWizWin.frame;
            CGFloat nw = 520.0, nh = 175.0;
            NSRect nf = NSMakeRect(f.origin.x + (f.size.width - nw) / 2.0, f.origin.y + (f.size.height - nh), nw, nh);
            [gWizWin setFrame:nf display:YES animate:YES];
        }
    } else if ([body isEqualToString:@"resize:expanded"]) {
        if (gWizWin) {
            NSRect f = gWizWin.frame;
            CGFloat nw = 780.0, nh = 740.0;
            NSRect nf = NSMakeRect(f.origin.x + (f.size.width - nw) / 2.0, f.origin.y + (f.size.height - nh), nw, nh);
            [gWizWin setFrame:nf display:YES animate:YES];
        }
    } else if ([body isEqualToString:@"resize:lb-max"]) {
        if (gWizWin) {
            if (!self.hasSavedPreMaxFrame) {
                self.savedPreMaxFrame = gWizWin.frame;
                self.hasSavedPreMaxFrame = YES;
            }
            NSRect vf = NSScreen.mainScreen.visibleFrame;
            CGFloat nw = MIN(1240.0, vf.size.width - 60.0);
            CGFloat nh = MIN(880.0, vf.size.height - 50.0);
            if (gWizWin.frame.size.width < nw || gWizWin.frame.size.height < nh) {
                NSRect nf = NSMakeRect(vf.origin.x + (vf.size.width - nw) / 2.0,
                                       vf.origin.y + (vf.size.height - nh) / 2.0,
                                       nw, nh);
                [gWizWin setFrame:nf display:YES animate:YES];
            }
        }
    } else if ([body isEqualToString:@"resize:lb-restore"]) {
        if (gWizWin && self.hasSavedPreMaxFrame) {
            [gWizWin setFrame:self.savedPreMaxFrame display:YES animate:YES];
            self.hasSavedPreMaxFrame = NO;
        }
    } else if ([body hasPrefix:@"openUrl:"]) {
        NSString *uStr = [[body substringFromIndex:[@"openUrl:" length]] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSURL *u = [NSURL URLWithString:uStr];
        if (u && ([u.scheme isEqualToString:@"https"] || [u.scheme isEqualToString:@"http"])) {
            [[NSWorkspace sharedWorkspace] openURL:u];
        }
    } else if ([body hasPrefix:@"openIncognitoSerp:"]) {
        NSString *uStr = [[body substringFromIndex:[@"openIncognitoSerp:" length]] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSURL *u = [NSURL URLWithString:uStr];
        // v2.9.35 L6: exactly google.com or a subdomain (evilgoogle.com is refused).
        NSString *host = [u.host lowercaseString] ?: @"";
        BOOL googleHost = [host isEqualToString:@"google.com"] || [host hasSuffix:@".google.com"];
        if (u && [u.scheme isEqualToString:@"https"] && googleHost) {
            if (ez2_chrome_bin() != nil) {
                NSTask *t = [[NSTask alloc] init];
                [t setLaunchPath:@"/usr/bin/open"];
                [t setArguments:@[@"-na", @"Google Chrome", @"--args", @"--incognito", uStr]];
                @try { [t launch]; } @catch (NSException *e) {}
            } else {
                [[NSWorkspace sharedWorkspace] openURL:u];
            }
        }
    } else if ([body hasPrefix:@"slimOldMedia:"]) {
        NSString *payload = [body substringFromIndex:[@"slimOldMedia:" length]];
        NSRange nl1 = [payload rangeOfString:@"\n"];
        if (nl1.location != NSNotFound) {
            NSString *dir = [[payload substringToIndex:nl1.location] stringByExpandingTildeInPath];
            NSString *rest = [payload substringFromIndex:nl1.location + 1];
            NSRange nl2 = [rest rangeOfString:@"\n"];
            if (nl2.location != NSNotFound) {
                NSString *filesJson = [rest substringToIndex:nl2.location];
                NSString *indexStr = [rest substringFromIndex:nl2.location + 1];
                // v2.9.34 P0-2/P0-3: never while a batch is recording; files are
                // moved to <dir>/_archive/ (never deleted), index written via Rust.
                if (ez2_is_recording() || gSlimRunning) {
                    ez2_notify_index_write(1, @"slim");
                    return;
                }
                gSlimRunning = YES;
                // v2.9.35 M9/M10: decide each real destination first, write the index
                // with those paths, then move; a failed move puts its row back.
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    NSArray *files = [NSJSONSerialization JSONObjectWithData:[filesJson dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
                    id parsed = [NSJSONSerialization JSONObjectWithData:[indexStr dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingMutableContainers error:nil];
                    if (![files isKindOfClass:[NSArray class]] || ![parsed isKindOfClass:[NSArray class]]) {
                        gSlimRunning = NO;
                        dispatch_async(dispatch_get_main_queue(), ^{ ez2_notify_index_write(2, @"slim"); });
                        return;
                    }
                    NSMutableArray *rows = (NSMutableArray *)parsed;
                    NSFileManager *fm = [NSFileManager defaultManager];
                    NSString *archDir = [dir stringByAppendingPathComponent:@"_archive"];
                    [fm createDirectoryAtPath:archDir withIntermediateDirectories:YES attributes:nil error:nil];
                    NSMutableDictionary *destFor = [NSMutableDictionary dictionary];   // baseName -> dest name in _archive
                    NSMutableSet *taken = [NSMutableSet set];
                    for (id fn in files) {
                        if (![fn isKindOfClass:[NSString class]]) continue;
                        NSString *baseName = [(NSString *)fn lastPathComponent];
                        if (![baseName hasSuffix:@".mp4"] || baseName.length < 5) continue;
                        if (![fm fileExistsAtPath:[dir stringByAppendingPathComponent:baseName]]) continue;
                        NSString *destName = baseName;
                        if ([fm fileExistsAtPath:[archDir stringByAppendingPathComponent:destName]] || [taken containsObject:destName]) {
                            destName = [NSString stringWithFormat:@"%@-%@.mp4", [baseName stringByDeletingPathExtension],
                                        [[[NSUUID UUID] UUIDString] substringToIndex:8]];
                        }
                        [taken addObject:destName];
                        destFor[baseName] = destName;
                    }
                    // rows the wizard marked: f == "" and archived_f == "_archive/<baseName>"
                    NSMutableSet *wizMarked = [NSMutableSet set];   // archived_f values the wizard set in this run
                    NSUInteger skippedMissing = 0;
                    for (id r in rows) {
                        if (![r isKindOfClass:[NSMutableDictionary class]]) continue;
                        NSString *af = [r[@"archived_f"] isKindOfClass:[NSString class]] ? r[@"archived_f"] : nil;
                        if (![af hasPrefix:@"_archive/"]) continue;
                        NSString *bn = [af substringFromIndex:[@"_archive/" length]];
                        if (![files containsObject:bn]) continue;   // archived in an earlier run: leave it
                        if (!destFor[bn]) {
                            // v2.9.36 L8: the MP4 is no longer in the folder, so nothing will
                            // be moved; put the row back the way it was instead of pointing
                            // it at an _archive/ file that will never exist.
                            [r removeObjectForKey:@"archived_f"];
                            r[@"f"] = [bn stringByDeletingPathExtension];
                            skippedMissing++;
                            continue;
                        }
                        r[@"archived_f"] = [@"_archive/" stringByAppendingString:destFor[bn]];
                        [wizMarked addObject:r[@"archived_f"]];
                    }
                    NSString *txt = ez2_serialize_index_rows(rows);
                    int rc = txt ? ez2_write_index([dir UTF8String], [txt UTF8String]) : 2;
                    if (rc != 0) {
                        gSlimRunning = NO;
                        dispatch_async(dispatch_get_main_queue(), ^{ ez2_notify_index_write(rc, @"slim"); });
                        return;   // nothing moved
                    }
                    unsigned long long freedBytes = 0;
                    NSUInteger moved = 0, failed = 0;
                    NSMutableDictionary *failedSize = [NSMutableDictionary dictionary];   // "_archive/<dest>" -> KB
                    for (NSString *bn in destFor) {
                        NSString *src = [dir stringByAppendingPathComponent:bn];
                        unsigned long long sz = [[fm attributesOfItemAtPath:src error:nil] fileSize];
                        if ([fm moveItemAtPath:src toPath:[archDir stringByAppendingPathComponent:destFor[bn]] error:nil]) {
                            freedBytes += sz;
                            moved++;
                        } else {
                            failed++;
                            failedSize[[@"_archive/" stringByAppendingString:destFor[bn]]] = @(sz / 1024);
                        }
                    }
                    // v2.9.36 M6: a failed move is put back on the index as it is on disk
                    // now, changing only the rows that point at that file, so nothing
                    // written meanwhile (a recording, another edit) is overwritten.
                    int rc2 = 0;
                    if (failed) {
                        // a recording that starts in between refuses the write (rc 1):
                        // wait for it and read the file again so its new rows are kept.
                        for (int tries = 0; tries < 40; tries++) {
                            if (tries > 0) [NSThread sleepForTimeInterval:3.0];
                            if (ez2_is_recording()) { rc2 = 1; continue; }
                            NSMutableArray *now = ez2_read_index_rows(dir);
                            if (!now) { rc2 = 5; break; }
                            for (id r in now) {
                                if (![r isKindOfClass:[NSMutableDictionary class]]) continue;
                                NSString *af = [r[@"archived_f"] isKindOfClass:[NSString class]] ? r[@"archived_f"] : nil;
                                if (!af || !failedSize[af] || ![wizMarked containsObject:af]) continue;
                                NSString *dest = [af substringFromIndex:[@"_archive/" length]];
                                NSString *orig = nil;
                                for (NSString *bn in destFor) { if ([destFor[bn] isEqualToString:dest]) { orig = bn; break; } }
                                if (!orig) continue;
                                [r removeObjectForKey:@"archived_f"];
                                r[@"f"] = [orig stringByDeletingPathExtension];
                                r[@"mp4_kb"] = failedSize[af];
                            }
                            NSString *txt2 = ez2_serialize_index_rows(now);
                            rc2 = txt2 ? ez2_write_index([dir UTF8String], [txt2 UTF8String]) : 2;
                            if (rc2 != 1) break;
                        }
                    }
                    gSlimRunning = NO;
                    unsigned long long freedKB = freedBytes / 1024;
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (gWizWebView) {
                            NSString *js = [NSString stringWithFormat:@"if(window.onMediaSlimmed)onMediaSlimmed(%lu,%llu,%lu,%d,%lu);", (unsigned long)moved, freedKB, (unsigned long)failed, rc2, (unsigned long)skippedMissing];
                            [gWizWebView evaluateJavaScript:js completionHandler:nil];
                        }
                    });
                });
            }
        }
    } else if ([body hasPrefix:@"copyText:"]) {
        NSString *txt = [body substringFromIndex:[@"copyText:" length]];
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        [pb clearContents];
        [pb setString:(txt ?: @"") forType:NSPasteboardTypeString];
    } else if ([body isEqualToString:@"close"]) {
        [NSApp terminate:nil];
    }
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    if (sender == gWizWin) {
        NSAlert *al = [[NSAlert alloc] init];
        [al setAlertStyle:NSAlertStyleWarning];
        [al setMessageText:@"確定要關閉「Ez2 無痕查看」嗎？"];
        if (ez2_is_recording()) {
            // v2.9.36 L10: say plainly that a running batch will be cut short.
            [al setInformativeText:@"⚠️ 自動錄影正在進行中。\n\n現在結束會中斷這個批次：正在錄的這組不會完成，之後的關鍵字也不會錄。已完成的紀錄與影片都會保留，之後可在 Tab 4 按「▶ 續跑未完成」補錄。\n\n結束前會等幾秒讓錄影收尾。"];
        } else {
            [al setInformativeText:@"點擊左上角紅色 ✕ 將會結束整個程式。\n\n若只是要關閉預覽大圖或影片彈窗，請點「取消」，並改按視窗右上角紅色的「關閉 ✕」按鈕。"];
        }
        [al addButtonWithTitle:@"取消（繼續使用）"];
        [al addButtonWithTitle:@"確定結束程式"];
        return ([al runModal] == NSAlertSecondButtonReturn);
    }
    return YES;
}

- (void)windowWillClose:(NSNotification *)notification {
    if (notification.object == gWizWin) {
        ez2_cleanup_session();
        [NSApp terminate:nil];
    }
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    ez2_cleanup_session();
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    ez2_start_http_api();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (!self.handledURL) {
            // v2.9.36 M5: Accessibility is no longer needed (no key typing since v2.9.35).
            // "Set up" now means screen recording is allowed.
            BOOL screenOk = CGPreflightScreenCaptureAccess();
            BOOL authorized = screenOk;
            BOOL chromeOk = (ez2_chrome_bin() != nil);
            if (!chromeOk) {
                NSAlert *al = [[NSAlert alloc] init];
                [al setMessageText:@"缺少相依程式：Google Chrome"];
                [al setInformativeText:@"「Ez2 無痕查看」需要 Google Chrome 才能開啟無痕搜尋與自動錄影。\n\n是否同意立即前往下載並安裝 Google Chrome？"];
                [al addButtonWithTitle:@"同意安裝 Google Chrome"];
                [al addButtonWithTitle:@"稍後再說"];
                if ([al runModal] == NSAlertFirstButtonReturn) {
                    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://www.google.com/chrome/"]];
                }
            }
            BOOL ffOk = has_ffmpeg();
            NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
            if (!ffOk && ![ud boolForKey:@"skipFfmpegPrompt"]) {
                NSAlert *ffAl = [[NSAlert alloc] init];
                [ffAl setMessageText:@"建議安裝影片壓縮元件：ffmpeg"];
                [ffAl setInformativeText:@"原由：未偵測到 ffmpeg，自動錄影將保留未壓縮原片；安裝後可自動壓縮 MP4 以利報告嵌入與傳輸。\n\n實測數據對比（16 秒無痕錄影）：\n• 未壓縮原片：約 4.1 MB\n• 經 ffmpeg 壓縮：約 212 KB（體積縮小約 95%，節省近 19 倍空間，畫質依然清晰且支援網頁秒開）\n\n是否同意立即安裝？"];
                [ffAl addButtonWithTitle:@"同意安裝 ffmpeg"];
                [ffAl addButtonWithTitle:@"這次先不裝"];
                [ffAl addButtonWithTitle:@"不再提醒（我不裝）"];
                NSModalResponse r = [ffAl runModal];
                if (r == NSAlertFirstButtonReturn) {
                    run_install_ffmpeg();
                } else if (r == NSAlertThirdButtonReturn) {
                    [ud setBool:YES forKey:@"skipFfmpegPrompt"];
                    [ud synchronize];
                }
            }
            NSString *curVer = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"0";
            NSString *lastVer = [ud stringForKey:@"lastSeenVersion"];
            BOOL isNewer = (lastVer != nil) && ([curVer compare:lastVer options:NSNumericSearch] == NSOrderedDescending);
            BOOL expand = (!authorized) || isNewer;
            NSString *reason = !authorized
                ? @"首次安裝：請先允許「螢幕錄製」"
                : (isNewer ? [NSString stringWithFormat:@"已更新至 v%@（預設展開教學）", curVer]
                           : [NSString stringWithFormat:@"同版本 v%@（預設收合）", curVer]);
            [ud setObject:curVer forKey:@"lastSeenVersion"];
            [ud synchronize];
            [self showSetupWizardWindow:authorized screenOk:screenOk expand:expand reason:reason];
        }
    });
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        AppDelegate *delegate = [[AppDelegate alloc] init];
        [NSApp setDelegate:delegate];
        [NSApp run];
    }
    return 0;
}
