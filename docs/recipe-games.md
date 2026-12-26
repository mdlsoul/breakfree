# Games and calls

![Only selected sites use the proxy, games and calls go direct](images/en/games.svg)

**Usually there is nothing to do.** Games and calls go direct, past the proxy, unless they or the device itself have a proxy rule.

## If the delay went up

1. In **Routing**, check for a **Route via proxy** rule covering the game. Under **Routing > Devices**, check whether the console is set to **Proxy**.
2. Click **Add device** or **Edit** beside the console and choose **Direct (bypass proxy)**. This applies to every app on the console.
3. Click **Save**, then **Apply**.

Compare the ping on the same game server before and after.

## A route for the whole device

To send all traffic of a console or another device through the proxy, create a [rule for the device](recipe-devices.md) and compare the ping with different servers.
