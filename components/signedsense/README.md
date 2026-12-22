# signedsense (ESP-IDF component)

Signs sensor readings on the device and chains them, so anyone can later prove a log was never edited. Format and rules: [docs/SPEC.md](https://github.com/Santhosh-zeta/signedsense/blob/main/docs/SPEC.md).

* `include/signedsense/`: the portable C99 core (`ss_record.h`, `ss_logger.h`, `ss_sha256.h`). No heap and no platform code, so it also builds on any other microcontroller.
* `include/signedsense_esp.h`: the ESP-IDF ports, an NVS chain-state store and a software signer.
* For a key that never leaves a secure element, add the `signedsense_atecc608` component.

```c
ss_logger_begin(&logger, &signer, &store);   // once per boot
ss_logger_sign_line(&logger, time_ms, SS_FLAG_TIME_SYNCED, readings, count, line, sizeof(line), NULL);
```

Requires ESP-IDF 6.0 or newer. See [`examples/coldbox`](https://github.com/Santhosh-zeta/signedsense/tree/main/examples/coldbox) for a complete firmware.
