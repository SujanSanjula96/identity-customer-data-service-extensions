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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.identity.cds.client.exception.CDSClientException;
import org.wso2.identity.cds.client.exception.CDSException;
import org.wso2.identity.cds.client.exception.CDSServerException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_ADD_USER;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_DELETE_USER_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_SET_USER_CLAIM_VALUES_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_SET_USER_CLAIM_VALUE_WITH_ID;

/**
 * This class handles communication with the Customer Data Service (CDS).
 */
public class CDSClient {

    private static final Log log = LogFactory.getLog(CDSClient.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    // The second value is the path of the org: /t/{root_handle} or /t/{root_handle}/o/{org_id}.
    private static final String PROFILE_SYNC_API = "%s%s/cds/api/v1/profiles/sync";
    private static final String PROFILE_SCHEMA_SYNC_API = "%s%s/cds/api/v1/profile-schema/sync";
    private static final String ORGANIZATION_SYNC_API = "%s%s/cds/api/v1/organizations/event-sync";
    // The CDS config is set on the root organization only.
    private static final String CONFIG_SYNC_API = "%s/t/%s/cds/api/v1/config/sync";
    private static final String CDS_ENABLED = "cds_enabled";
    // Service credentials are synced on the root organization only.
    private static final String SERVICE_CREDENTIALS_SYNC_API = "%s/t/%s/cds/api/v1/service-credentials/sync";
    private static final String SERVICE_CREDENTIALS_UPDATED = "SERVICE_CREDENTIALS_UPDATED";
    private static final String ORG_ID = "org_id";
    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";
    private static final String CONTENT_TYPE = "Content-Type";
    private static final String AUTHORIZATION = "Authorization";
    private static final String APPLICATION_JSON = "application/json";
    private static final String EVENT = "event";
    private static final int HTTP_OK = 200;
    private static final int HTTP_BAD_REQUEST = 400;
    private static final int HTTP_CLIENT_ERROR_MIN = 400;
    private static final int HTTP_SERVER_ERROR_MIN = 500;
    private static final int HTTP_NO_CONTENT = 204;
    private static final int HTTP_NOT_FOUND = 404;
    private static final int HTTP_METHOD_NOT_ALLOWED = 405;
    private static final String CDS_NOT_ENABLED_ERROR_CODE = "CDS-16001";
    private static final String SERVICE_CREDENTIALS_NOT_CONFIGURED_ERROR_CODE = "CDS-16004";
    private static final String USER_ID = "userId";
    // The syncs of these user events are sent again once when they fail without a response or with a 5xx status.
    // CDS cannot recover them from a later event: a lost delete, for example, leaves the profile of the deleted
    // user in CDS. CDS applies them by user ID, so a sync that CDS already applied is safe to send again.
    static final int USER_SYNC_MAX_ATTEMPTS = 2;
    private static final Set<String> RETRIED_USER_EVENTS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            POST_ADD_USER, POST_DELETE_USER_WITH_ID, POST_SET_USER_CLAIM_VALUE_WITH_ID,
            POST_SET_USER_CLAIM_VALUES_WITH_ID)));

    /**
     * Send a user event, such as a user change or a sign-in, to CDS with POST /profiles/sync.
     *
     * @param event   Name of the event.
     * @param payload Body of the sync. The event is added to it.
     * @param tenant  Tenant domain.
     */
    public static void triggerIdentityDataSync(String event, Map<String, Object> payload, String tenant) {

        payload.put(EVENT, event);
        send(SyncTarget.user(tenant, event, payload.get(USER_ID)), payload, () -> buildProfileSyncAPI(tenant));
    }

    /**
     * Send the user event of a new user to CDS with POST /profiles/sync. It is the same sync as
     * {@link #triggerIdentityDataSync(String, Map, String)}.
     *
     * @param event   Name of the event.
     * @param payload Body of the sync. The event is added to it.
     * @param tenant  Tenant domain.
     */
    public static void triggerProfileSync(String event, Map<String, Object> payload, String tenant) {

        triggerIdentityDataSync(event, payload, tenant);
    }

    /**
     * Send an attribute change to CDS with POST /profile-schema/sync.
     *
     * @param payload Body of the sync, with the event.
     * @param tenant  Tenant domain.
     */
    public static void triggerProfileSchemasync(Map<String, Object> payload, String tenant) {

        send(SyncTarget.schema(tenant, payload.get(EVENT)), payload, () -> buildProfileSchemaSyncAPI(tenant));
    }

    /**
     * Send an organization event to CDS with POST /organizations/event-sync.
     *
     * @param payload Body of the sync, with the event and the org ID.
     * @param tenant  Tenant domain the event is sent through.
     */
    public static void triggerOrganizationSync(Map<String, Object> payload, String tenant) {

        send(SyncTarget.organization(tenant, payload.get(EVENT), payload.get(ORG_ID)), payload,
                () -> buildSyncAPI(ORGANIZATION_SYNC_API, tenant));
    }

    /**
     * Send a sync to CDS. A sync that is not applied is logged once, with {@link SyncFailureLog}, whatever the cause.
     * A sync never fails the operation of the Identity Server that sent it, so an unexpected error is logged the same
     * way and not thrown.
     */
    private static void send(SyncTarget target, Map<String, Object> payload, SyncURL syncURL) {

        try {
            String json;
            try {
                json = MAPPER.writeValueAsString(payload);
            } catch (JsonProcessingException e) {
                target.failed("The sync cannot be written as JSON. " + SyncFailureLog.reasonOf(e), e);
                return;
            }
            String url;
            try {
                url = syncURL.build();
            } catch (OrganizationManagementException e) {
                target.failed("The CDD path of the organization cannot be resolved. " +
                        SyncFailureLog.reasonOf(e), e);
                return;
            }
            log.info("[CDD-ORG-SYNC] " + target.describe("URL") + ": " + url);
            if (url == null) {
                // Utils reports a CDD service URL that cannot be used once, so each sync is skipped at DEBUG.
                if (log.isDebugEnabled()) {
                    log.debug(target.describe("is not sent") + ". The CDD service URL is not configured correctly.");
                }
                return;
            }
            if (target.isRetried()) {
                sendWithRetry(target, url, json);
            } else {
                sendOnce(target, url, json);
            }
        } catch (RuntimeException e) {
            target.failed(SyncFailureLog.reasonOf(e), e);
        }
    }

    /**
     * Send a sync once. CDS gets the change again with a later event, as with a sign-in, or reads it again itself.
     */
    private static void sendOnce(SyncTarget target, String url, String json) {

        PostResult result;
        try {
            result = post(url, json);
        } catch (IOException e) {
            log.info("[CDD-ORG-SYNC] " + target.describe("I/O error") + ": " + e.getMessage());
            target.failed(SyncFailureLog.reasonOf(e), e);
            return;
        }
        log.info("[CDD-ORG-SYNC] " + target.describe("response") + ": status " + result.statusCode +
                (result.succeeded() ? "" : ", " + result.reason()));
        if (result.succeeded() || result.isCdsNotEnabled()) {
            target.debugDone(result, 1);
            return;
        }
        target.failed(result.reason(), null);
    }

    /**
     * Send the sync of a user event in {@link #RETRIED_USER_EVENTS}. One that fails without a response or with a 5xx
     * status is sent again once, and it is logged as not applied only when every attempt fails.
     */
    private static void sendWithRetry(SyncTarget target, String url, String json) {

        List<String> failures = new ArrayList<>();
        IOException lastException = null;
        for (int attempt = 1; attempt <= USER_SYNC_MAX_ATTEMPTS; attempt++) {
            try {
                PostResult result = post(url, json);
                if (result.succeeded() || result.isCdsNotEnabled()) {
                    target.debugDone(result, attempt);
                    return;
                }
                if (!result.isServerError()) {
                    // CDS refused the sync, so sending it again would fail the same way.
                    target.failed(result.reason(), null);
                    return;
                }
                failures.add(result.shortReason());
            } catch (IOException e) {
                lastException = e;
                failures.add(SyncFailureLog.reasonOf(e));
            }
            if (attempt < USER_SYNC_MAX_ATTEMPTS && log.isDebugEnabled()) {
                log.debug(String.format("%s (%s). Retrying once.", target.describe("failed"),
                        Utils.sanitizeForLog(failures.get(failures.size() - 1))));
            }
        }
        target.failed(String.format("%d attempts failed: %s", USER_SYNC_MAX_ATTEMPTS, String.join("; ", failures)),
                lastException);
    }

    /**
     * Send the CDS enable config of a tenant to CDS with POST /config/sync. The call is synchronous, so the caller
     * knows if CDS accepted the value.
     *
     * @param tenant     Tenant domain.
     * @param cdsEnabled The new value.
     * @throws CDSException CDSClientException if CDS returns a 4xx status. CDSServerException if CDS is not
     *                      configured, cannot be reached, or returns another status.
     */
    public static void updateCDSConfig(String tenant, boolean cdsEnabled) throws CDSException {

        String serviceURL = Utils.getCDSServiceURL();
        String credentials = Utils.getBase64EncodedCredentials();
        if (StringUtils.isBlank(serviceURL) || StringUtils.isBlank(credentials)) {
            String error = "The Customer Data Directory service URL is not configured correctly.";
            throw new CDSServerException(error, error, null);
        }

        String sanitizedTenant = Utils.sanitizeForLog(tenant);
        try {
            CloseableHttpClient client = CDSHttpClient.get();
            HttpPost httpPost = new HttpPost(String.format(CONFIG_SYNC_API, serviceURL, tenant));
            httpPost.setConfig(CDSHttpClient.adminRequestConfig());
            httpPost.setEntity(new StringEntity(
                    MAPPER.writeValueAsString(Collections.singletonMap(CDS_ENABLED, cdsEnabled)),
                    StandardCharsets.UTF_8));
            httpPost.setHeader(CONTENT_TYPE, APPLICATION_JSON);
            httpPost.setHeader(AUTHORIZATION, "Basic " + credentials);

            try (CloseableHttpResponse response = client.execute(httpPost)) {
                int statusCode = response.getStatusLine().getStatusCode();
                if (statusCode == HTTP_OK) {
                    if (log.isDebugEnabled()) {
                        log.debug("CDD config update succeeded for tenant: " + sanitizedTenant);
                    }
                    return;
                }

                String responseBody = "";
                if (response.getEntity() != null && response.getEntity().getContent() != null) {
                    responseBody = new String(response.getEntity().getContent().readAllBytes(),
                            StandardCharsets.UTF_8);
                }
                CdsError cdsError = parseCdsError(responseBody);
                String description = String.format("The Customer Data Directory returned status %d, code %s: %s",
                        statusCode, cdsError.code, cdsError.description);
                if (statusCode >= HTTP_CLIENT_ERROR_MIN && statusCode < HTTP_SERVER_ERROR_MIN) {
                    throw new CDSClientException(cdsError.message, description, cdsError.code);
                }
                throw new CDSServerException(cdsError.message, description, cdsError.code);
            }
        } catch (IOException e) {
            // The caller logs the exception, which keeps this one as its cause.
            if (log.isDebugEnabled()) {
                log.debug("I/O error while updating the CDD config of tenant: " + sanitizedTenant, e);
            }
            throw new CDSServerException("The Customer Data Directory cannot be reached.",
                    "An I/O error occurred while the CDD configuration was sent.", null, e);
        }
    }

    /**
     * Send a POST request to CDS and read its response.
     *
     * @param url      URL of the API.
     * @param jsonBody Body of the request.
     * @return The status and the error of the response.
     * @throws IOException If the request cannot be sent or the response cannot be read.
     */
    private static PostResult post(String url, String jsonBody) throws IOException {

        CloseableHttpClient client = CDSHttpClient.get();
        HttpPost httpPost = new HttpPost(url);
        httpPost.setEntity(new StringEntity(jsonBody, StandardCharsets.UTF_8));
        httpPost.setHeader(CONTENT_TYPE, APPLICATION_JSON);
        httpPost.setHeader(AUTHORIZATION, "Basic " + Utils.getBase64EncodedCredentials());

        try (CloseableHttpResponse response = client.execute(httpPost)) {
            int statusCode = response.getStatusLine().getStatusCode();
            String responseBody = "";

            if (response.getEntity() != null && response.getEntity().getContent() != null) {
                responseBody = new String(response.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
            }
            if (statusCode == HTTP_OK || statusCode == HTTP_NO_CONTENT) {
                return new PostResult(statusCode, null);
            }
            return new PostResult(statusCode, parseCdsError(responseBody));
        }
    }

    /**
     * CDS rejects sync requests sent for an organization that has not enabled the customer data service. That is an
     * expected response for such organizations rather than a sync failure, so it is not logged as a warning.
     *
     * @param statusCode HTTP status code of the CDS response.
     * @param errorCode  Error code returned by CDS.
     * @return true if the response indicates that CDS is not enabled for the organization.
     */
    static boolean isCdsNotEnabled(int statusCode, String errorCode) {
        return statusCode == HTTP_BAD_REQUEST && CDS_NOT_ENABLED_ERROR_CODE.equals(errorCode);
    }

    /**
     * Send the credentials of the application CDS calls the Identity Server with for a tenant, with
     * POST /service-credentials/sync. CDS gets a token with the credentials before it stores them.
     *
     * @param tenant       Tenant domain of a root organization.
     * @param orgId        Organization ID of the tenant, which CDS keys the credentials by.
     * @param clientId     Client ID of the application.
     * @param clientSecret Client secret of the application.
     * @return false if CDS does not store service credentials: it has no encryption key (CDS-16004), or it is a CDS
     * without the endpoint. CDS then uses its configured client for every organization.
     * @throws CDSException CDSClientException if CDS refuses the credentials. CDSServerException if CDS is not
     *                      configured, cannot be reached, or fails.
     */
    public static boolean syncServiceCredentials(String tenant, String orgId, String clientId, String clientSecret)
            throws CDSException {

        String serviceURL = Utils.getCDSServiceURL();
        String credentials = Utils.getBase64EncodedCredentials();
        if (StringUtils.isBlank(serviceURL) || StringUtils.isBlank(credentials)) {
            String error = "The Customer Data Directory service URL is not configured correctly.";
            throw new CDSServerException(error, error, null);
        }

        Map<String, String> event = new HashMap<>();
        event.put(EVENT, SERVICE_CREDENTIALS_UPDATED);
        event.put(ORG_ID, orgId);
        event.put(CLIENT_ID, clientId);
        event.put(CLIENT_SECRET, clientSecret);

        String sanitizedTenant = Utils.sanitizeForLog(tenant);
        try {
            CloseableHttpClient client = CDSHttpClient.get();
            HttpPost httpPost = new HttpPost(String.format(SERVICE_CREDENTIALS_SYNC_API, serviceURL, tenant));
            httpPost.setConfig(CDSHttpClient.adminRequestConfig());
            httpPost.setEntity(new StringEntity(MAPPER.writeValueAsString(event), StandardCharsets.UTF_8));
            httpPost.setHeader(CONTENT_TYPE, APPLICATION_JSON);
            httpPost.setHeader(AUTHORIZATION, "Basic " + credentials);

            try (CloseableHttpResponse response = client.execute(httpPost)) {
                int statusCode = response.getStatusLine().getStatusCode();
                if (statusCode == HTTP_OK || statusCode == HTTP_NO_CONTENT) {
                    if (log.isDebugEnabled()) {
                        log.debug("CDD service credentials sync succeeded for tenant: " + sanitizedTenant);
                    }
                    return true;
                }
                if (statusCode == HTTP_NOT_FOUND || statusCode == HTTP_METHOD_NOT_ALLOWED) {
                    // A CDS without the endpoint uses its configured client.
                    return false;
                }

                String responseBody = "";
                if (response.getEntity() != null && response.getEntity().getContent() != null) {
                    responseBody = new String(response.getEntity().getContent().readAllBytes(),
                            StandardCharsets.UTF_8);
                }
                CdsError cdsError = parseCdsError(responseBody);
                if (statusCode == HTTP_BAD_REQUEST && SERVICE_CREDENTIALS_NOT_CONFIGURED_ERROR_CODE.equals(
                        cdsError.code)) {
                    return false;
                }
                String description = String.format("The Customer Data Directory returned status %d, code %s: %s",
                        statusCode, cdsError.code, cdsError.description);
                if (statusCode >= HTTP_CLIENT_ERROR_MIN && statusCode < HTTP_SERVER_ERROR_MIN) {
                    throw new CDSClientException(cdsError.message, description, cdsError.code);
                }
                throw new CDSServerException(cdsError.message, description, cdsError.code);
            }
        } catch (IOException e) {
            // The caller logs the exception, which keeps this one as its cause.
            if (log.isDebugEnabled()) {
                log.debug("I/O error while syncing the CDD service credentials of tenant: " + sanitizedTenant, e);
            }
            throw new CDSServerException("The Customer Data Directory cannot be reached.",
                    "An I/O error occurred while the service credentials were sent.", null, e);
        }
    }

    private static CdsError parseCdsError(String responseBody) {
        if (responseBody == null || responseBody.isBlank()) {
            return new CdsError("n/a", "n/a", "n/a");
        }

        try {
            JsonNode node = MAPPER.readTree(responseBody);
            return new CdsError(
                    getTextOrDefault(node, "code", "n/a"),
                    getTextOrDefault(node, "message", "n/a"),
                    getTextOrDefault(node, "description", "n/a")
            );
        } catch (JsonProcessingException e) {
            return new CdsError("parse_error", "Unexpected response format", "Unable to parse error response");
        }
    }

    private static String getTextOrDefault(JsonNode node, String field, String defaultValue) {
        JsonNode v = node.get(field);
        return (v == null || v.isNull()) ? defaultValue : v.asText();
    }

    // Build the Profile Sync API URL
    private static String buildProfileSyncAPI(String tenant) throws OrganizationManagementException {

        return buildSyncAPI(PROFILE_SYNC_API, tenant);
    }

    // Build the Profile Schema Sync API URL
    private static String buildProfileSchemaSyncAPI(String tenant) throws OrganizationManagementException {

        return buildSyncAPI(PROFILE_SCHEMA_SYNC_API, tenant);
    }

    // Build a sync API URL for the organization of the tenant.
    private static String buildSyncAPI(String format, String tenant) throws OrganizationManagementException {

        String serviceURL = Utils.getCDSServiceURL();
        if (StringUtils.isBlank(serviceURL)) {
            return null;
        }
        return String.format(format, serviceURL, OrganizationPathResolver.pathOf(tenant));
    }

    /**
     * The status of a response of CDS, and the error it returned when it did not succeed.
     */
    private static final class PostResult {
        private final int statusCode;
        private final CdsError cdsError;

        private PostResult(int statusCode, CdsError cdsError) {
            this.statusCode = statusCode;
            this.cdsError = cdsError;
        }

        private boolean succeeded() {
            return cdsError == null;
        }

        private boolean isCdsNotEnabled() {
            return cdsError != null && CDSClient.isCdsNotEnabled(statusCode, cdsError.code);
        }

        private boolean isServerError() {
            return statusCode >= HTTP_SERVER_ERROR_MIN;
        }

        private String reason() {
            return SyncFailureLog.reasonOf(statusCode, cdsError.code, cdsError.message, cdsError.description);
        }

        // The reason of one attempt among several.
        private String shortReason() {
            return "status=" + statusCode + ", code=" + cdsError.code;
        }
    }

    /**
     * Builds the URL of a sync, which needs the CDD path of the organization. Null when the CDD service URL is not
     * configured correctly.
     */
    @FunctionalInterface
    private interface SyncURL {

        String build() throws OrganizationManagementException;
    }

    /**
     * What a sync is about, for its logs: the sync, the tenant, the event, and the user or the organization.
     */
    private static final class SyncTarget {

        private final String operation;
        private final String tenant;
        private final Object event;
        private final Object userId;
        private final Object organizationId;

        private SyncTarget(String operation, String tenant, Object event, Object userId, Object organizationId) {

            this.operation = operation;
            this.tenant = tenant;
            this.event = event;
            this.userId = userId;
            this.organizationId = organizationId;
        }

        static SyncTarget user(String tenant, Object event, Object userId) {

            return new SyncTarget(SyncFailureLog.PROFILE_SYNC, tenant, event, userId, null);
        }

        static SyncTarget schema(String tenant, Object event) {

            return new SyncTarget(SyncFailureLog.PROFILE_SCHEMA_SYNC, tenant, event, null, null);
        }

        static SyncTarget organization(String tenant, Object event, Object organizationId) {

            return new SyncTarget(SyncFailureLog.ORGANIZATION_SYNC, tenant, event, null, organizationId);
        }

        boolean isRetried() {

            return SyncFailureLog.PROFILE_SYNC.equals(operation) && RETRIED_USER_EVENTS.contains(event);
        }

        void failed(String reason, Throwable cause) {

            if (SyncFailureLog.ORGANIZATION_SYNC.equals(operation)) {
                SyncFailureLog.organizationSyncFailed(log, tenant, event, organizationId, reason, cause);
            } else if (SyncFailureLog.PROFILE_SYNC.equals(operation)) {
                SyncFailureLog.userSyncFailed(log, operation, tenant, event, userId, reason, cause);
            } else {
                SyncFailureLog.syncFailed(log, operation, tenant, event, reason, cause);
            }
        }

        void debugDone(PostResult result, int attempt) {

            if (log.isDebugEnabled()) {
                log.debug(String.format("%s on attempt %d.", describe(result.succeeded() ? "succeeded" :
                        "is skipped as CDD is not enabled"), attempt));
            }
        }

        String describe(String outcome) {

            StringBuilder text = new StringBuilder("CDD ").append(operation).append(' ').append(outcome)
                    .append(" for tenant: ").append(Utils.sanitizeForLog(tenant))
                    .append(", event: ").append(Utils.sanitizeForLog(event));
            if (userId != null) {
                text.append(", user: ").append(Utils.sanitizeForLog(userId));
            }
            if (organizationId != null) {
                text.append(", organization: ").append(Utils.sanitizeForLog(organizationId));
            }
            return text.toString();
        }
    }

    private static final class CdsError {
        private final String code;
        private final String message;
        private final String description;

        private CdsError(String code, String message, String description) {
            this.code = code;
            this.message = message;
            this.description = description;
        }
    }
}
