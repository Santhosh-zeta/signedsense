# signedsense_atecc608

A SignedSense signer for the Microchip ATECC608 secure element. The private key is made inside the chip at the factory (Trust&GO, TrustFLEX) and can never be read out, so copying the ESP32's flash does not let anyone forge records.

```c
#include "signedsense_atecc608.h"

signedsense_atecc608_t atecc;
ss_signer_t signer;
signedsense_atecc608_config_t cfg = SIGNEDSENSE_ATECC608_CONFIG_DEFAULT();
ESP_ERROR_CHECK(signedsense_atecc608_init(&atecc, &signer, &cfg));
```

Set the I2C pins under *Component config → esp-cryptoauthlib* in `idf.py menuconfig`. Wiring, provisioning and the address of each part are in [docs/HARDWARE.md](../../docs/HARDWARE.md).
