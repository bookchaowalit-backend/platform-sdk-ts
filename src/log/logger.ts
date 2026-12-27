export type LogLevel = "debug" | "info" | "warn" | "error";

export type LogEntry = {
  time: string;
  level: LogLevel;
  appId: string;
  message: string;
  data?: Record<string, unknown>;
};

/** ที่ส่ง log ไป เช่น Loki ของเรา; ถ้าส่งไม่ได้ให้ throw แล้ว log จะรอส่งรอบหน้า */
export type LogSink = (entries: LogEntry[]) => Promise<void>;

export type LoggerOptions = {
  appId: string;
  sink?: LogSink;
  /** เก็บ log รอส่งได้สูงสุดกี่รายการ เกินแล้วทิ้งของเก่าสุด (ค่าเริ่มต้น 5000) */
  maxBuffer?: number;
  /** ส่งเมื่อสะสมครบกี่รายการ (ค่าเริ่มต้น 100) */
  batchSize?: number;
};

/**
 * log จะพักไว้ในแอปก่อน แล้วส่งเป็นชุด
 * ถ้าระบบ log กลางล่ม แอปยังทำงานต่อได้ และ log จะถูกส่งเมื่อระบบกลับมา
 */
export class Logger {
  private buffer: LogEntry[] = [];
  private dropped = 0;
  private flushing: Promise<void> | null = null;
  private readonly opts: Required<Omit<LoggerOptions, "sink">> & { sink?: LogSink };

  constructor(opts: LoggerOptions) {
    this.opts = { maxBuffer: 5000, batchSize: 100, ...opts };
  }

  debug(message: string, data?: Record<string, unknown>) {
    this.add("debug", message, data);
  }
  info(message: string, data?: Record<string, unknown>) {
    this.add("info", message, data);
  }
  warn(message: string, data?: Record<string, unknown>) {
    this.add("warn", message, data);
  }
  error(message: string, data?: Record<string, unknown>) {
    this.add("error", message, data);
  }

  private add(level: LogLevel, message: string, data?: Record<string, unknown>) {
    const entry: LogEntry = {
      time: new Date().toISOString(),
      level,
      appId: this.opts.appId,
      message,
      data,
    };
    if (!this.opts.sink) {
      (level === "error" ? console.error : console.log)(JSON.stringify(entry));
      return;
    }
    this.buffer.push(entry);
    if (this.buffer.length > this.opts.maxBuffer) {
      this.dropped += this.buffer.length - this.opts.maxBuffer;
      this.buffer.splice(0, this.buffer.length - this.opts.maxBuffer);
    }
    if (this.buffer.length >= this.opts.batchSize) void this.flush();
  }

  /** ส่ง log ที่ค้างอยู่ทั้งหมด (เรียกตอนปิดแอปด้วย) */
  flush(): Promise<void> {
    if (!this.opts.sink || this.buffer.length === 0) return Promise.resolve();
    if (this.flushing) return this.flushing;
    const batch = this.buffer.splice(0, this.buffer.length);
    this.flushing = this.opts
      .sink(batch)
      .catch(() => {
        // ส่งไม่ได้: เอากลับไปไว้หน้าคิว รอรอบหน้า
        this.buffer.unshift(...batch);
        if (this.buffer.length > this.opts.maxBuffer) {
          this.dropped += this.buffer.length - this.opts.maxBuffer;
          this.buffer.splice(0, this.buffer.length - this.opts.maxBuffer);
        }
      })
      .finally(() => {
        this.flushing = null;
      });
    return this.flushing;
  }

  stats() {
    return { pending: this.buffer.length, dropped: this.dropped };
  }
}
