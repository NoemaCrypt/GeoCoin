// GeoGpuMinerLauncher implementation — NSTask equivalent of the Qt QProcess pair.
#import "GeoGpuMinerLauncher.h"

@implementation GeoGpuDeviceInfo
@end

static const NSUInteger kMaxOutputBufferBytes = 1024 * 1024;

@interface GeoGpuMinerLauncher ()
@property (nonatomic, strong, nullable) NSTask* minerTask;
@property (nonatomic, strong, nullable) NSTask* probeTask;
@property (nonatomic, strong, nullable) NSFileHandle* minerStdin;
@end

@implementation GeoGpuMinerLauncher

- (instancetype)init
{
    if ((self = [super init])) {
        _backend = @"auto";
        _intensity = 0;
        _selectedDeviceIds = @[];
    }
    return self;
}

- (BOOL)running { return self.minerTask.running; }

- (NSString*)minerBinaryPath
{
    NSString* exe = @"geocoin-gpu-miner";
    NSString* executable = NSBundle.mainBundle.executablePath;
    NSString* directory = executable.length ? executable.stringByDeletingLastPathComponent
                                             : NSFileManager.defaultManager.currentDirectoryPath;
    NSArray<NSString*>* candidates = [directory.lastPathComponent isEqualToString:@"MacOS"]
        ? @[ @"../Helpers/geocoin-gpu-miner", @"../../../geocoin-gpu-miner", exe, @"bin/geocoin-gpu-miner" ]
        : @[ exe, @"bin/geocoin-gpu-miner" ];
    for (NSString* relative in candidates) {
        NSString* path = [directory stringByAppendingPathComponent:relative].stringByStandardizingPath;
        if ([NSFileManager.defaultManager isExecutableFileAtPath:path]) return path;
    }
    return [directory stringByAppendingPathComponent:exe];
}

- (void)probeDevices:(void (^)(NSArray<GeoGpuDeviceInfo*>* devices))completion
{
    self.lastError = nil;
    NSString* miner = [self minerBinaryPath];
    if (![NSFileManager.defaultManager isExecutableFileAtPath:miner]) {
        self.lastError = @"geocoin-gpu-miner was not found in the bundle.";
        if (completion) completion(@[]);
        return;
    }
    if (self.probeTask.running) [self.probeTask terminate];
    NSTask* task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:miner];
    task.arguments = @[ @"--list-devices", @"--stats-json" ];
    NSPipe* pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError = pipe;
    self.probeTask = task;

    NSError* error = nil;
    if (![task launchAndReturnError:&error]) {
        self.probeTask = nil;
        self.lastError = error.localizedDescription;
        if (completion) completion(@[]);
        return;
    }
    __weak GeoGpuMinerLauncher* weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        GeoGpuMinerLauncher* launcher = weakSelf;
        if (launcher.probeTask == task && task.running) [task terminate];
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSData* output = [pipe.fileHandleForReading readDataToEndOfFile];
        [task waitUntilExit];
        NSMutableArray<GeoGpuDeviceInfo*>* devices = [NSMutableArray array];
        NSString* text = [[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding];
        BOOL foundResult = NO;
        for (NSString* line in [text componentsSeparatedByString:@"\n"]) {
            NSData* json = [line dataUsingEncoding:NSUTF8StringEncoding];
            if (!json.length) continue;
            id result = [NSJSONSerialization JSONObjectWithData:json options:0 error:NULL];
            if (![result isKindOfClass:NSDictionary.class] || ![result[@"event"] isEqual:@"devices"]) continue;
            NSArray* rows = result[@"devices"];
            if (![rows isKindOfClass:NSArray.class]) continue;
            foundResult = YES;
            for (id row in rows) {
                if (![row isKindOfClass:NSDictionary.class] || ![row[@"available"] boolValue]) continue;
                NSString* backend = row[@"backend"];
                NSNumber* deviceId = row[@"id"];
                if (![backend isKindOfClass:NSString.class] || ![deviceId isKindOfClass:NSNumber.class]) continue;
                GeoGpuDeviceInfo* device = [[GeoGpuDeviceInfo alloc] init];
                device.backend = backend;
                device.id = deviceId.integerValue;
                device.name = [row[@"name"] isKindOfClass:NSString.class] ? row[@"name"] : backend;
                device.identity = [row[@"identity"] isKindOfClass:NSString.class] ? row[@"identity"] : nil;
                [devices addObject:device];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            GeoGpuMinerLauncher* launcher = weakSelf;
            if (!launcher || launcher.probeTask != task) return;
            launcher.probeTask = nil;
            if (!foundResult || task.terminationStatus != 0) {
                launcher.lastError = @"Could not detect GPU devices.";
                if (completion) completion(@[]);
            } else if (completion) {
                completion(devices);
            }
        });
    });
}

/// MiningPage::toggleGpuMining() argv (exact Qt order):
/// --url <rpc url> --rpc-user <user> --rpc-pass-file <file> --address <addr>
/// --backend <cuda|hip|opencl> --intensity <n> --continuous --control-stdin
/// --stats-json --devices <ids csv>
- (void)start
{
    if (self.minerTask.running) { [self stop]; return; }
    NSString* miner = [self minerBinaryPath];
    if (![[NSFileManager defaultManager] fileExistsAtPath:miner]) {
        self.lastError = @"geocoin-gpu-miner was not found in the bundle.";
        if (self.onStats) { self.onStats(@{ @"event": @"error",
                                            @"message": self.lastError }); }
        return;
    }
    NSMutableArray<NSString*>* args = [NSMutableArray array];
    [args addObjectsFromArray:@[ @"--url", self.rpcUrl ?: @"http://127.0.0.1:18332/" ]];
    [args addObjectsFromArray:@[ @"--rpc-user", self.rpcUser ?: @"geocoin" ]];
    [args addObjectsFromArray:@[ @"--rpc-pass-file",
                                 self.rpcPasswordFile ?: @"gpu_rpc_password" ]];
    [args addObjectsFromArray:@[ @"--address", self.miningAddress ?: @"" ]];
    [args addObjectsFromArray:@[ @"--backend", self.backend ]];
    [args addObjectsFromArray:@[ @"--intensity", [NSString stringWithFormat:@"%ld",
                                                  (long)self.intensity] ]];
    [args addObjectsFromArray:@[ @"--continuous", @"--control-stdin", @"--stats-json" ]];
    [args addObjectsFromArray:@[ @"--devices",
                                 [self.selectedDeviceIds componentsJoinedByString:@","] ]];

    NSTask* task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:miner];
    task.arguments = args;
    NSPipe* outPipe = [NSPipe pipe];
    NSPipe* inPipe = [NSPipe pipe];
    task.standardOutput = outPipe;
    task.standardError = outPipe;
    task.standardInput = inPipe;
    self.minerStdin = inPipe.fileHandleForWriting;
    self.minerTask = task;

    NSMutableData* buffer = [NSMutableData data];
    __weak GeoGpuMinerLauncher* weakSelf = self;
    NSFileHandle* fh = outPipe.fileHandleForReading;
    fh.readabilityHandler = ^(NSFileHandle* handle) {
        GeoGpuMinerLauncher* s = weakSelf;
        if (!s) {
            handle.readabilityHandler = nil;
            return;
        }
        NSData* data = nil;
        @try {
            data = handle.availableData;
        } @catch (NSException* exception) {
            (void)exception;
            handle.readabilityHandler = nil;
            return;
        }
        if (data.length == 0) {
            handle.readabilityHandler = nil;
            return;
        }
        if (buffer.length + data.length > kMaxOutputBufferBytes) {
            buffer.length = 0;
            if (data.length > kMaxOutputBufferBytes) {
                const NSUInteger offset = data.length - kMaxOutputBufferBytes;
                [buffer appendBytes:(const uint8_t*)data.bytes + offset length:kMaxOutputBufferBytes];
            } else {
                [buffer appendData:data];
            }
        } else {
            [buffer appendData:data];
        }

        const uint8_t* bytes = (const uint8_t*)buffer.bytes;
        const NSUInteger totalLength = buffer.length;
        NSUInteger lineStart = 0;
        for (NSUInteger i = 0; i < totalLength; ++i) {
            if (bytes[i] != 0x0A) {
                continue;
            }
            NSUInteger lineLen = i - lineStart;
            if (lineLen > 0 && bytes[lineStart + lineLen - 1] == 0x0D) {
                --lineLen;
            }
            NSData* lineData = [NSData dataWithBytes:bytes + lineStart length:lineLen];
            lineStart = i + 1;
            if (lineData.length == 0) {
                continue;
            }
            id parsed = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:nil];
            NSString* decodedLine = nil;
            if (![parsed isKindOfClass:[NSDictionary class]]) {
                decodedLine = [[NSString alloc] initWithData:lineData encoding:NSUTF8StringEncoding];
                if (!decodedLine) {
                    decodedLine = [[NSString alloc] initWithData:lineData encoding:NSISOLatin1StringEncoding] ?: @"";
                }
                decodedLine = [decodedLine stringByTrimmingCharactersInSet:
                               [NSCharacterSet whitespaceAndNewlineCharacterSet]];
                if (decodedLine.length == 0) {
                    continue;
                }
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                GeoGpuMinerLauncher* launcher = weakSelf;
                if (!launcher) { return; }
                if ([parsed isKindOfClass:[NSDictionary class]]) {
                    if (launcher.onStats) { launcher.onStats(parsed); }
                } else {
                    launcher.lastError = [decodedLine substringToIndex:MIN(decodedLine.length, (NSUInteger)1024)];
                    if (launcher.onStats) {
                        launcher.onStats(@{ @"event": @"raw", @"message": launcher.lastError });
                    }
                }
            });
        }
        if (lineStart > 0) {
            [buffer replaceBytesInRange:NSMakeRange(0, lineStart) withBytes:NULL length:0];
        }
        if (buffer.length >= kMaxOutputBufferBytes) {
            buffer.length = 0;
        }
    };
    task.terminationHandler = ^(NSTask* finished) {
        fh.readabilityHandler = nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            GeoGpuMinerLauncher* s = weakSelf;
            if (!s) { return; }
            if (s.minerTask == finished) {
                s.minerStdin = nil;
                s.minerTask = nil;
            }
            if (s.onExited) { s.onExited(finished.terminationStatus); }
        });
    };
    NSError* error = nil;
    BOOL launched = NO;
    @try {
        launched = [task launchAndReturnError:&error];
    } @catch (NSException* e) {
        self.lastError = e.reason;
        launched = NO;
    }
    if (!launched) {
        fh.readabilityHandler = nil;
        self.minerStdin = nil;
        self.minerTask = nil;
        if (error) { self.lastError = error.localizedDescription; }
        if (self.onStats) {
            self.onStats(@{ @"event": @"error",
                            @"message": self.lastError ?: @"Failed to launch GPU miner." });
        }
    }
}

- (void)stop
{
    NSFileHandle* stdinHandle = self.minerStdin;
    if (!stdinHandle) { return; }
    NSData* stopCommand = [@"stop\n" dataUsingEncoding:NSUTF8StringEncoding];
    if (@available(macOS 10.15, *)) {
        NSError* error = nil;
        (void)[stdinHandle writeData:stopCommand error:&error];
    } else {
        @try {
            [stdinHandle writeData:stopCommand];
        } @catch (NSException* exception) {
            (void)exception;
            // Pipe may already be closed if the miner exited concurrently.
        }
    }
}

@end
