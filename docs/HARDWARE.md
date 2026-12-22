# Hardware and keys

The whole point of SignedSense is that a record can only be signed by the device it claims to come from. That holds only as long as the private key stays inside the device. Where the key lives matters more than anything else on this page.

## Signers

| Signer | Component | Where the key lives | Can a copied flash image forge records? | Use it for |
|---|---|---|---|---|
| ATECC608 secure element | `signedsense_atecc608` | Inside the chip, made at the factory, never readable | No | Devices in the field |
| Software key | `signedsense` (`CONFIG_SIGNEDSENSE_SOFT_SIGNER`) | NVS in the ESP32's flash | Yes, unless flash encryption and NVS encryption are on | Development, demos, CI |
| Your own | any | wherever you put it | depends | Anything with an `ss_signer_t` |

A signer is two functions, so adding one for another secure element (an NXP SE050, an Infineon OPTIGA Trust M) or for a chip's built-in key storage is a small, self-contained change. See the open issues for the ones we would like next.

## ATECC608 wiring

The ATECC608 talks I2C and runs at 3.3 V. Breakout boards such as the Adafruit ATECC608 board, the Microchip DT100104 or a Trust&GO Click board work as they are.

| ATECC608 | ESP32 (example pins) | Notes |
|---|---|---|
| VCC | 3V3 | |
| GND | GND | |
| SDA | GPIO 21 | 4.7 kΩ pull-up to 3.3 V if the breakout has none |
| SCL | GPIO 22 | 4.7 kΩ pull-up to 3.3 V if the breakout has none |

Set the pins under *Component config → esp-cryptoauthlib* in `idf.py menuconfig`, and the address under *SignedSense ATECC608*:

| Part | 8-bit address | Key in slot 0 |
|---|---|---|
| ATECC608B Trust&GO (TNGTLS) | `0x6A` | made at the factory, locked |
| ATECC608B TrustFLEX | `0x6C` | made at the factory, locked |
| Blank ATECC608A/B | `0xC0` | none: you must configure and lock it first |

The signer refuses to start on a chip whose configuration and data zones are not locked, because an unlocked chip protects nothing.

## Build and flash

You need ESP-IDF 6.0 or newer.

```bash
cd examples/coldbox_atecc608      # or examples/coldbox for a software key
idf.py set-target esp32s3
idf.py menuconfig                 # pins, interval, Wi-Fi for time sync
idf.py build flash monitor | tee capture.txt
```

On the first boot the device prints its identity:

```
ss1-key:BHq3...
signedsense: device fingerprint 9c41f0...
```

Write the fingerprint on the device's label. That label is what you check against later; the key line in a log proves nothing by itself.

## Pinning the key

```bash
signedsense keys add capture.txt --label "PHC fridge 2" --fingerprint 9c41f0 -k keyring.json
signedsense verify capture.txt -k keyring.json
```

`--fingerprint` refuses the key unless it matches what you read off the label.

## Software key: making it safer

If you must ship a device with the software signer, turn on both:

* **Flash encryption** (`CONFIG_SECURE_FLASH_ENC_ENABLED`, release mode), so the flash cannot be read out over the pins.
* **NVS encryption** (`CONFIG_NVS_ENCRYPTION`), so the key in NVS is encrypted with keys held in eFuses.

Also enable **secure boot**, or anyone can flash firmware that prints the key. Even then, a secure element is the stronger choice.

## Time

Records carry the device clock and a `TIME_SYNCED` flag. The examples set the clock by NTP when you give them a Wi-Fi network. Without one, records have time `0`, and the verifier warns that their times cannot be trusted. A battery-backed RTC set at install time is the usual choice for loggers without network access.

## Flash wear

The chain state is a 42-byte NVS entry written once per record. NVS spreads writes across its pages, so even at one record a minute a default NVS partition lasts for decades. Use a bigger NVS partition if you log every few seconds.
