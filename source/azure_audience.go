package source

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// The audience rule for Azure managed identity.
//
// A managed identity answers a request for ANY resource in its tenant with an access token, and that token is a working credential at the resource. Minting one "as a proof" for https://management.azure.com and handing it to another cloud's STS would hand that STS the identity's Azure access. So the source only ever asks for a token whose resource cannot be a Microsoft service: an application ID URI under api://, an https:// application ID URI on a domain Microsoft does not operate, or a bare application (client) id that is not one of Microsoft's own.
//
// What this cannot see is whether a customer's own application accepts tokens. An audience naming an app registration that fronts a real API yields a token that API will honour, and the target that receives the proof could replay it there. Use an app registration that exposes no API and is assigned to nothing; api://AzureADTokenExchange, which nothing accepts as a bearer token, is the one for an Azure target.

// microsoftHostSuffixes are the domains Microsoft serves resources from. A host equal to one, or under one, is refused. Not exhaustive, and it does not need to be for the common case: the service tokens worth stealing are on these.
var microsoftHostSuffixes = []string{
	// Named by the rule: every Azure public-cloud resource, Entra, Graph.
	"azure.com", "azure.net", "windows.net", "microsoft.com", "microsoftonline.com",
	// Sovereign clouds.
	"azure.us", "azure.cn", "microsoft.us", "microsoftonline.us", "microsoftonline.cn",
	"usgovcloudapi.net", "chinacloudapi.cn", "microsoftazure.de", "cloudapi.de",
	// Services with domains of their own.
	"azuresynapse.net", "azuredatabricks.net", "azurecr.io", "azure-api.net", "azurewebsites.net",
	"azure-devices.net", "azurehdinsight.net", "azureedge.net", "azurefd.net", "azurecontainerapps.io",
	"visualstudio.com", "loganalytics.io", "applicationinsights.io",
	"office.com", "office365.com", "office.net", "sharepoint.com", "outlook.com", "live.com",
	"dynamics.com", "powerbi.com", "powerapps.com", "powerplatform.com", "skype.com", "msidentity.com",
}

// microsoftResourceAppIDs are application ids of Microsoft first-party resources, which Entra accepts in place of the resource URI. Best effort: the two id families Microsoft reserves are matched by shape in isMicrosoftAppID, and these are the common ones outside them.
var microsoftResourceAppIDs = map[string]string{
	"797f4846-ba00-4fd7-ba43-dac1f8f63013": "Azure Resource Manager",
	"cfa8b339-82a2-471a-a3c9-0fc0be7a4093": "Azure Key Vault",
	"e406a681-f3d4-42a8-90b6-c2b029497af1": "Azure Storage",
	"022907d3-0f1b-48f7-badc-1ba6abab6d66": "Azure SQL Database",
	"123cd850-d9df-40bd-94d5-c9f07b7fa203": "Azure Database for PostgreSQL and MySQL",
	"a232010e-820c-4083-83bb-3ace5fc29d0b": "Azure Cosmos DB",
	"80a10ef9-8168-493d-abf9-3297c4ef6e3c": "Azure Service Bus",
	"80369ed6-5f11-4dd9-bef3-692475845e77": "Azure Event Hubs",
	"7d312290-28c8-473c-a0ed-8e53749b6d6d": "Azure AI services",
	"e9f49c6b-5ce5-44c8-925d-015017e9f7ad": "Azure Data Lake",
	"ddbf3205-c6bd-46ae-8127-60eb93363864": "Azure Batch",
	"ca7f3f0b-7d91-482c-8e09-c5d840d0eac5": "Log Analytics",
	"6dae42f8-4368-4678-94ff-3960e28e3630": "Azure Kubernetes Service",
	"2ff814a6-3304-4ab8-85cb-cd0e6f879c1d": "Azure Databricks",
	"499b84ac-1321-427f-aa17-267ca6975798": "Azure DevOps",
	"c5393580-f805-4401-95e8-94b7a6ef2fc2": "Office 365 Management APIs",
}

var guidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// isMicrosoftAppID reports whether a lower-case GUID is a Microsoft first-party application, and which.
func isMicrosoftAppID(guid string) (string, bool) {
	if name, ok := microsoftResourceAppIDs[guid]; ok {
		return name, true
	}
	// 0000000X-0000-0000-c000-000000000000 (Microsoft Graph is 00000003) and 0000000X-0000-0ff1-ce00-000000000000 (Exchange, SharePoint) are Microsoft's own.
	if strings.HasSuffix(guid, "-0000-0000-c000-000000000000") || strings.HasSuffix(guid, "-0000-0ff1-ce00-000000000000") {
		return "a Microsoft first-party application", true
	}
	return "", false
}

// isMicrosoftHost reports whether host is, or is under, a domain Microsoft serves resources from.
func isMicrosoftHost(host string) bool {
	for _, suffix := range microsoftHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// managedIdentityAudience decides whether an Azure managed identity may be asked for a token with this audience. Every refusal is core.ErrNonFederatableSource and says what to configure instead.
func managedIdentityAudience(audience string) error {
	refuse := func(why string) error {
		return fmt.Errorf("%w: an Azure managed identity cannot mint a proof for audience %q: %s. "+
			"Register an application in the tenant that exposes no API and set the target's audience to its "+
			"application ID URI (api://<application-id>), or to api://AzureADTokenExchange for an Azure target",
			core.ErrNonFederatableSource, audience, why)
	}
	if strings.ContainsFunc(audience, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return refuse("it contains whitespace or a control character")
	}
	if strings.HasSuffix(strings.ToLower(audience), "/.default") {
		return refuse("it is a scope, not a resource; drop the /.default")
	}
	lower := strings.ToLower(audience)
	if guidPattern.MatchString(lower) {
		if name, ok := isMicrosoftAppID(lower); ok {
			return refuse("that application id is " + name + ", and the token would be a working credential for it")
		}
		return nil
	}
	u, err := url.Parse(audience)
	if err != nil || (u.Scheme != "api" && u.Scheme != "https") || u.Opaque != "" {
		return refuse("it is not an Entra application ID URI (api://… or https://…) or an application id, so " +
			"the managed identity has no token to issue for it")
	}
	if u.User != nil {
		return refuse("it carries user information")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return refuse("it names no application")
	}
	if isMicrosoftHost(host) {
		return refuse("it names a Microsoft resource (" + host + "), and the token would be a working " +
			"credential for that service, disclosed to the target")
	}
	// api://<application-id> is the default application ID URI, so the same ids are refused in that position.
	if name, ok := isMicrosoftAppID(host); ok {
		return refuse("that application id is " + name + ", and the token would be a working credential for it")
	}
	return nil
}
