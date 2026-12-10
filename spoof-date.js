// BioStar 1.x temporary diagnostic date offset.
// Preserve the passage of time, but report UTC time 365 days earlier
// through the API that worked in the manual Frida test.
// NOTE: This may alter server-side timestamps and access-control behavior.
const OFFSET_DAYS = 3650;
const TICKS_PER_DAY = 864000000000; // FILETIME: 100-nanosecond ticks
const UINT32 = 4294967296;

const offsetTicks = OFFSET_DAYS * TICKS_PER_DAY;
const offsetLow = offsetTicks % UINT32;
const offsetHigh = Math.floor(offsetTicks / UINT32);

const address = Module.findExportByName(
    "kernel32.dll", "GetSystemTimeAsFileTime"
);
if (address === null) {
    throw new Error("GetSystemTimeAsFileTime not found");
}

Interceptor.attach(address, {
    onEnter(args) {
        this.filetime = args[0];
    },
    onLeave() {
        const p = this.filetime;
        if (p.isNull()) return;

        const low = p.readU32();
        const high = p.add(4).readU32();
        const borrow = low < offsetLow ? 1 : 0;

        p.writeU32((low - offsetLow) >>> 0);
        p.add(4).writeU32((high - offsetHigh - borrow) >>> 0);
    }
});

send({ status: "ready", detail: "Time offset active: -" + OFFSET_DAYS + " days" });
