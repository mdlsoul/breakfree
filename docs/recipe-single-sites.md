# Single sites through the proxy

![ChatGPT uses the proxy while other sites stay direct](images/en/routes.svg)

Open **Routing > Add rule**.

![A rule for ChatGPT from a ready preset](images/en/ui-rule.png)

1. Name the rule.
2. Select **Popular presets ▾ > OpenAI**.
3. If there is no preset for your site, enter its domain and click **Add**.
4. Choose **Route via proxy**.
5. Under **Destination** choose a [tested proxy server](nodes.md).
6. Check **Block without proxy** if the site [must not see your usual address](protection.md#protecting-single-sites). We recommend it for ChatGPT. The box requires [secure DNS](dns.md).
7. Click **Save**, then **Apply**.

Ready presets need geodata, which the installer downloads. If a rule shows a warning, click **Settings > Geodata > Update now**.

Under **Overview > Where will this connection go?** check the domain of ChatGPT and of any other site. Only ChatGPT should use the proxy.
