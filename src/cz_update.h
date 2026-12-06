/*
 * Firmware updates over Connectivitizer: a new firmware is installed from the Connectivitizer app
 * (or `cz ui <device>/update` on a computer), through the same end-to-end encrypted session as
 * everything else.
 *
 * The device offers one more service, "update": a small web server of its own that answers only
 * connections from this device itself (127.0.0.1), which is where Connectivitizer's sessions come
 * from. Nobody in the local network can reach it, only an app that holds the shared key. It serves
 * its own page, so the project's own screen stays as it is.
 *
 * A new firmware is written to the free app slot while the running one keeps working, and is
 * checked as a whole before the device restarts with it. After the restart it is on trial: it is
 * kept once it is back online, and if it crashes or does not get online within the trial time,
 * the device goes back to the firmware before it by itself.
 *
 * Needs a partition table with two app slots (otadata, ota_0, ota_1): the Arduino default has
 * them. With ESP-IDF, CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y makes the trial work (the Arduino
 * core has it).
 *
 * ESP-IDF:
 *
 *   cz_update_add(&config, "1.4.0");            // before cz_agent_create: adds the service "update"
 *   cz_agent *agent = cz_agent_create(&config);
 *   cz_update_start(agent);                     // the update server and the trial of a new firmware
 *
 * Arduino: Connectivitizer.enableUpdates("1.4.0") before begin().
 */
#ifndef CZ_UPDATE_H
#define CZ_UPDATE_H

#include "cz.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The name of the service, and the local port of its web server (only reachable from the device itself). */
#define CZ_UPDATE_SERVICE "update"
#ifndef CZ_UPDATE_PORT
#define CZ_UPDATE_PORT 3242
#endif

/* How long a new firmware has to get online before the device goes back to the one before. */
#ifndef CZ_UPDATE_TRIAL_SECONDS
#define CZ_UPDATE_TRIAL_SECONDS 300
#endif

/*
 * Adds the service "update" to the configuration, and `version` as the firmware's version (shown
 * on the update page and in the web app) unless app_version is set. Call it before
 * cz_agent_create. False when all CZ_MAX_SERVICES services are taken.
 */
bool cz_update_add(cz_config *config, const char *version);

/*
 * Starts the update server and watches the trial of a new firmware: once the agent is online, the
 * firmware is kept. False when the server could not be started (the reason is logged).
 */
bool cz_update_start(cz_agent *agent);

/* Stops the update server. A firmware on trial stays on trial. */
void cz_update_stop(void);

#ifdef __cplusplus
}
#endif

#endif
