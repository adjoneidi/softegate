// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module
//
// SplitTunnel.h
// Split Tunneling (IP/CIDR, Domain, GeoIP) configuration, rule engine,
// Windows route manager, local Split-DNS proxy, and Win32 configuration dialog.

#ifndef SPLITTUNNEL_H
#define SPLITTUNNEL_H

#include "CedarType.h"

#include "Mayaqua/Network.h"

// Command ID for vpncmgr menu (outside PenCore resource.h _APS_NEXT_COMMAND_VALUE 40111)
#define CMD_SPLIT_TUNNEL				40150

// Split tunneling modes
#define SPLIT_TUNNEL_MODE_EXCLUDE		0	// Everything via VPN except listed items (Bypass)
#define SPLIT_TUNNEL_MODE_INCLUDE		1	// Only listed items via VPN (Direct default)

// Defaults
#define SPLIT_TUNNEL_DEFAULT_GEOIP_URL	"https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone"
#define SPLIT_TUNNEL_MAX_URL_LEN		512
#define SPLIT_TUNNEL_MAX_COUNTRIES_LEN	512
#define SPLIT_TUNNEL_MAX_PATH_LEN		512
#define SPLIT_TUNNEL_MAX_DOMAIN_LEN		256

// IPv4 CIDR entry in host byte order (start/end inclusive range after aggregation)
typedef struct SPLIT_TUNNEL_RANGE4
{
	UINT Start;		// Host byte order
	UINT End;		// Host byte order (inclusive)
} SPLIT_TUNNEL_RANGE4;

// IPv4 CIDR block (host byte order network address + prefix length 0..32)
typedef struct SPLIT_TUNNEL_CIDR4
{
	UINT Network;	// Host byte order
	UCHAR Prefix;	// 0..32
} SPLIT_TUNNEL_CIDR4;

// IPv6 CIDR block
typedef struct SPLIT_TUNNEL_CIDR6
{
	IPV6_ADDR Network;
	UCHAR Prefix;	// 0..128
} SPLIT_TUNNEL_CIDR6;

// Domain rule
typedef struct SPLIT_TUNNEL_DOMAIN
{
	char Pattern[SPLIT_TUNNEL_MAX_DOMAIN_LEN];	// Lowercase, without leading "*." if Wildcard=true
	bool Wildcard;								// Matches Pattern itself and *.Pattern
} SPLIT_TUNNEL_DOMAIN;

// User-editable Split Tunneling configuration
typedef struct SPLIT_TUNNEL_CONFIG
{
	bool Enabled;
	UINT Mode;									// SPLIT_TUNNEL_MODE_EXCLUDE or SPLIT_TUNNEL_MODE_INCLUDE
	bool EnableDnsProxy;						// Start local Split-DNS proxy on 127.0.0.1:53
	bool ResolveDomainsOnConnect;				// Resolve non-wildcard domains immediately on connect/reload
	bool IncludeIPv6;							// Also apply IPv6 CIDR rules when present
	char GeoIpUrlTemplate[SPLIT_TUNNEL_MAX_URL_LEN];
	char GeoIpCountries[SPLIT_TUNNEL_MAX_COUNTRIES_LEN];	// Comma-separated 2-letter codes, e.g. "IR,DE,US"
	LIST *Domains;								// List of char* (raw trimmed lines)
	LIST *IpLines;								// List of char* (raw trimmed lines)
} SPLIT_TUNNEL_CONFIG;

// Compiled & aggregated rule set ready for fast matching and route injection
typedef struct SPLIT_TUNNEL_RULES
{
	SPLIT_TUNNEL_CIDR4 *Cidr4;
	UINT NumCidr4;
	UINT RawCidr4Count;							// Before aggregation (for UI stats)
	SPLIT_TUNNEL_CIDR6 *Cidr6;
	UINT NumCidr6;
	SPLIT_TUNNEL_DOMAIN *Domains;
	UINT NumDomains;
	UINT GeoIpFileCount;
	UINT GeoIpRawCidrCount;
} SPLIT_TUNNEL_RULES;

// GeoIP country summary for UI display
typedef struct SPLIT_TUNNEL_GEOIP_INFO
{
	char Code[8];
	bool Exists;
	UINT NumEntries;
	UINT64 FileSize;
} SPLIT_TUNNEL_GEOIP_INFO;

// Config lifecycle & persistence
SPLIT_TUNNEL_CONFIG *SplitTunnelNewConfig(void);
void SplitTunnelFreeConfig(SPLIT_TUNNEL_CONFIG *cfg);
void SplitTunnelNormalizeDomainLine(const char *src, char *dst, UINT dst_size);
void SplitTunnelNormalizeCountryCode(const char *src, char *dst, UINT dst_size);
LIST *SplitTunnelParseCountryCodes(const char *csv);
void SplitTunnelFreeStringList(LIST *list);

bool SplitTunnelGetBaseDirW(wchar_t *dst, UINT dst_size);
bool SplitTunnelGetConfigPathW(wchar_t *dst, UINT dst_size);
bool SplitTunnelGetGeoIpDirW(wchar_t *dst, UINT dst_size);
bool SplitTunnelGetGeoIpFilePathW(const char *country_code, wchar_t *dst, UINT dst_size);

bool SplitTunnelLoadConfig(SPLIT_TUNNEL_CONFIG *cfg);
bool SplitTunnelSaveConfig(const SPLIT_TUNNEL_CONFIG *cfg);

// Rule compilation, CIDR aggregation & matching
SPLIT_TUNNEL_RULES *SplitTunnelCompileRules(const SPLIT_TUNNEL_CONFIG *cfg);
void SplitTunnelFreeRules(SPLIT_TUNNEL_RULES *rules);
bool SplitTunnelParseCidr4(const char *line, SPLIT_TUNNEL_CIDR4 *out);
bool SplitTunnelParseCidr6(const char *line, SPLIT_TUNNEL_CIDR6 *out);
UINT SplitTunnelAggregateRanges4(SPLIT_TUNNEL_RANGE4 *ranges, UINT count, SPLIT_TUNNEL_CIDR4 **out_cidrs);
bool SplitTunnelMatchDomain(const SPLIT_TUNNEL_RULES *rules, const char *domain);
UINT64 SplitTunnelGetConfigStamp(const SPLIT_TUNNEL_CONFIG *cfg);

// GeoIP inspection
UINT SplitTunnelCountGeoIpEntries(const char *country_code, UINT64 *out_file_size, bool *out_exists);
bool SplitTunnelValidateGeoIpFileW(const wchar_t *path, UINT *out_valid_entries);

// Utility conversion (host byte order uint32 -> SoftEther IP)
void SplitTunnelUintToIp4(UINT host_ip, IP *out);
void SplitTunnelPrefixToMask4(UCHAR prefix, IP *out);
void SplitTunnelPrefixToMask6(UCHAR prefix, IP *out);

#ifdef OS_WIN32
// Forward declarations from VLanWin32.h / Cedar.h
void *SplitTunnelStart(SESSION *s, ROUTE_TRACKING *t);
void SplitTunnelTick(SESSION *s, ROUTE_TRACKING *t, void *state);
void SplitTunnelStop(SESSION *s, ROUTE_TRACKING *t, void *state);
bool SplitTunnelIsIncludeMode(void *state);

// GeoIP download (blocking; call from background thread in UI)
bool SplitTunnelDownloadGeoIp(const char *url_template, const char *country_code,
	wchar_t *status_msg, UINT status_msg_size, UINT *out_count);

// Win32 modal configuration dialog (called from vpncmgr)
void SplitTunnelShowDialog(void *parent_hwnd);
void SplitTunnelInstallMainMenu(void *hmenu);
#endif // OS_WIN32

#endif // SPLITTUNNEL_H
