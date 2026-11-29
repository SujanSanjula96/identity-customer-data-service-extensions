/*
 * Copyright (c) (2025-2026), Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.identity.cds.client;

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.securevault.SecretResolver;
import org.wso2.securevault.SecretResolverFactory;
import org.wso2.securevault.commons.MiscellaneousUtil;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * This class contains utility methods for the Customer Data Management Service client.
 */
public class Utils {

    private static final Log LOG = LogFactory.getLog(Utils.class);
    private static final String SERVER_URL = "CustomerDataService.ServerURL";
    private static final String SYNC_URL = "CustomerDataService.SyncURL";
    private static final String HTTPS = "https";
    private static final String HTTP = "http";
    private static final String LOCALHOST = "localhost";
    private static final Pattern IPV4_LITERAL = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final AtomicReference<String> REPORTED_SERVICE_URL = new AtomicReference<>();

    /**
     * The URL the Identity Server calls CDD on: [customer_data_service] sync_url, or server_url when sync_url is not
     * set.
     *
     * @return The CDD URL, or null if it is not configured correctly.
     */
    public static String getCDSServiceURL() {

        String serviceURL = StringUtils.trimToNull(IdentityUtil.getProperty(SYNC_URL));
        if (serviceURL == null) {
            serviceURL = StringUtils.trimToNull(IdentityUtil.getProperty(SERVER_URL));
        }
        if (serviceURL == null) {
            return null;
        }
        return isAllowedServiceURL(serviceURL) ? serviceURL : null;
    }

    /**
     * Check that the CDD URL uses HTTPS. HTTP is accepted for localhost.
     *
     * @param serviceURL The configured CDD URL.
     * @return true if the URL can be used.
     */
    static boolean isAllowedServiceURL(String serviceURL) {

        URI uri;
        try {
            uri = new URI(serviceURL);
        } catch (URISyntaxException e) {
            reportOnce(serviceURL, true, "The CDD service URL is not a valid URL.");
            return false;
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (HTTPS.equalsIgnoreCase(scheme) && StringUtils.isNotBlank(host)) {
            return true;
        }
        if (HTTP.equalsIgnoreCase(scheme) && isLoopbackHost(host)) {
            reportOnce(serviceURL, false, "The CDD service URL uses HTTP. Use HTTPS when CDD is not on localhost.");
            return true;
        }
        reportOnce(serviceURL, true, "The CDD service URL must use HTTPS.");
        return false;
    }

    /**
     * Check if a host is localhost, 127.0.0.0/8 or ::1.
     *
     * @param host Host of the URL.
     * @return true for a loopback host.
     */
    static boolean isLoopbackHost(String host) {

        if (StringUtils.isBlank(host)) {
            return false;
        }
        String address = host;
        if (address.startsWith("[") && address.endsWith("]")) {
            address = address.substring(1, address.length() - 1);
        }
        if (LOCALHOST.equalsIgnoreCase(address)) {
            return true;
        }
        if (!IPV4_LITERAL.matcher(address).matches() && !address.contains(":")) {
            return false;
        }
        try {
            return InetAddress.getByName(address).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private static void reportOnce(String serviceURL, boolean error, String message) {

        if (serviceURL.equals(REPORTED_SERVICE_URL.getAndSet(serviceURL))) {
            return;
        }
        if (error) {
            LOG.error(message);
        } else {
            LOG.warn(message);
        }
    }

    /**
     * Where the Identity Server sends its syncs, and how CDD has to serve them for that.
     *
     * @return The message, or null when CDD is not enabled or no URL is set.
     */
    public static String describeSyncTarget() {

        if (!isCDSEnabled()) {
            return null;
        }
        String syncURL = StringUtils.trimToNull(IdentityUtil.getProperty(SYNC_URL));
        if (syncURL != null) {
            return "CDD syncs go to sync_url " + sanitizeForLog(syncURL) + ": CDD has to serve them on sync.addr.";
        }
        String serverURL = StringUtils.trimToNull(IdentityUtil.getProperty(SERVER_URL));
        if (serverURL == null) {
            return null;
        }
        return "CDD syncs go to server_url " + sanitizeForLog(serverURL) +
                ", as sync_url is not set: CDD has to serve them on addr.";
    }

  // Get Base64 encoded credentials for CDS admin user
    public static String getBase64EncodedCredentials() {

      String usernameProp =
              IdentityUtil.getProperty("CustomerDataService.AdminUsername");
      String passwordProp =
              IdentityUtil.getProperty("CustomerDataService.AdminPassword");

      String resolvedUserName = resolveIfRequired("CustomerDataService.AdminUsername",
                      StringUtils.trimToNull(usernameProp));

      String resolvedPassword = resolveIfRequired("CustomerDataService.AdminPassword",
                      StringUtils.trimToNull(passwordProp));

      if (StringUtils.isBlank(resolvedUserName) || StringUtils.isBlank(resolvedPassword)) {
          return "";
      }

      String credentials = resolvedUserName + ":" + resolvedPassword;

      return Base64.getEncoder()
              .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
  }


    public static boolean isCDSEnabled() {
        String cdsEnabled = IdentityUtil.getProperty("CustomerDataService.Enable");
        return Boolean.parseBoolean(cdsEnabled);
    }

    // Resolve secrets if secure vault is enabled
    public static String resolveIfRequired(String key, String value) {

        if (value == null) {
            return null;
        }

        Properties props = new Properties();
        props.put(key, value);

        SecretResolver resolver = SecretResolverFactory.create(props);

        if (resolver != null && resolver.isInitialized()) {
            return MiscellaneousUtil.resolve(value, resolver);
        }
        return value;
    }

    /**
     * Prevent CRLF/log forging.
     * Updated to handle more edge cases and satisfy scanners.
     */
    public static String sanitizeForLog(Object input) {
        if (input == null) {
            return "null";
        }
        String clean = String.valueOf(input);
        if (StringUtils.isBlank(clean)) {
            return "empty";
        }
        // Comprehensive CRLF replacement
        return clean.replace("\r", "_")
                .replace("\n", "_")
                .replaceAll("(?i)%0a", "_")
                .replaceAll("(?i)%0d", "_");
    }
}
