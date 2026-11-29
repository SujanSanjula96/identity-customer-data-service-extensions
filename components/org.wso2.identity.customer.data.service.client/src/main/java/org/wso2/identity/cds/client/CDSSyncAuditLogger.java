/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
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
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.utils.AuditLog;
import org.wso2.identity.cds.client.internal.CDSClientDataHolder;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Writes one Identity Server audit record for each call that the Identity Server makes to CDS to sync data: when
 * CDS takes the sync, when CDS skips it, and when it fails after its last attempt, or is not sent. The records let
 * operators find the syncs that CDS did not get, as nothing sends a failed sync again later.
 * <p>
 * The records go through {@link LoggerUtils#triggerAuditLogEvent(AuditLog.AuditLogBuilder)}, as the other Identity
 * Server components do. The Identity Server writes them in the v2 format when the enableV2AuditLogs system property
 * is true, and in the v1 format when it is not. It never writes both.
 * <p>
 * The records hold no personal data: the user is identified by the user ID only, as in the user management audit
 * records of the Identity Server. They never hold claims, user names, the profile cookie, credentials, or the bodies
 * and messages of the requests and responses.
 */
final class CDSSyncAuditLogger {

    private static final Log log = LogFactory.getLog(CDSSyncAuditLogger.class);

    // The v1 format prints the result of every record as Success, so the outcome is part of the action.
    static final String ACTION_SUCCESS = "Sync-To-CDD-Success";
    static final String ACTION_SKIPPED = "Sync-To-CDD-Skipped";
    static final String ACTION_FAILURE = "Sync-To-CDD-Failure";

    static final String SYNC = "Sync";
    static final String EVENT = "Event";
    static final String TENANT_DOMAIN = "TenantDomain";
    static final String ATTEMPTS = "Attempts";
    static final String HTTP_STATUS = "HttpStatus";
    static final String ERROR_CODE = "ErrorCode";
    static final String ERROR_TYPE = "ErrorType";
    static final String ENABLED = "Enabled";

    // The reasons a sync is not sent.
    static final String ORGANIZATION_NOT_RESOLVED = "OrganizationNotResolved";
    static final String PAYLOAD_NOT_SERIALIZED = "PayloadNotSerialized";
    static final String NOT_CONFIGURED = "NotConfigured";

    // The error code of CDS is recorded only when it has this form, such as CDS-16001, so the record never holds
    // other text from the response.
    private static final Pattern ERROR_CODE_PATTERN = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private CDSSyncAuditLogger() {

    }

    /**
     * Start the record of the sync of a user. The record targets the user ID, or the organization when there is no
     * user ID.
     *
     * @param sync   Name of the sync, such as identity-data-sync.
     * @param event  Name of the event that the sync sends.
     * @param tenant Tenant domain.
     * @param userId ID of the user.
     * @return The record.
     */
    static SyncRecord ofUser(String sync, String event, String tenant, Object userId) {

        if (userId == null || StringUtils.isBlank(userId.toString())) {
            return new SyncRecord(sync, event, tenant, LoggerUtils.Target.Organization.name(), null);
        }
        return new SyncRecord(sync, event, tenant, LoggerUtils.Target.User.name(), userId.toString());
    }

    /**
     * Start the record of the sync of an organization.
     *
     * @param sync   Name of the sync, such as organization-sync.
     * @param event  Name of the event that the sync sends, or null.
     * @param tenant Tenant domain.
     * @param orgId  ID of the organization, or null to use the organization of the tenant domain.
     * @return The record.
     */
    static SyncRecord ofOrganization(String sync, String event, String tenant, String orgId) {

        return new SyncRecord(sync, event, tenant, LoggerUtils.Target.Organization.name(), orgId);
    }

    /**
     * The audit record of one sync call. Call one of the methods that write it once, when the call is complete.
     */
    static final class SyncRecord {

        private final String tenant;
        private final String targetType;
        private final String targetId;
        private final Map<String, Object> data = new LinkedHashMap<>();
        private boolean written;

        private SyncRecord(String sync, String event, String tenant, String targetType, String targetId) {

            this.tenant = tenant;
            this.targetType = targetType;
            this.targetId = targetId;
            data.put(SYNC, sync);
            putIfNotBlank(EVENT, event);
            putIfNotBlank(TENANT_DOMAIN, tenant);
        }

        /**
         * Add a value that is not personal data to the record.
         */
        SyncRecord with(String key, Object value) {

            if (value != null) {
                data.put(key, value);
            }
            return this;
        }

        /**
         * Write the record of a sync that CDS took.
         */
        void succeeded(int statusCode, int attempts) {

            write(ACTION_SUCCESS, statusCode, null, null, attempts);
        }

        /**
         * Write the record of a sync that CDS answered, but did not apply, such as when CDS is not enabled for the
         * organization.
         */
        void skipped(int statusCode, String errorCode, int attempts) {

            write(ACTION_SKIPPED, statusCode, errorCode, null, attempts);
        }

        /**
         * Write the record of a sync that CDS refused or failed, after the last attempt.
         */
        void failed(int statusCode, String errorCode, int attempts) {

            write(ACTION_FAILURE, statusCode, errorCode, null, attempts);
        }

        /**
         * Write the record of a sync that got no response after the last attempt.
         */
        void failed(Throwable error, int attempts) {

            write(ACTION_FAILURE, null, null, error == null ? null : error.getClass().getSimpleName(), attempts);
        }

        /**
         * Write the record of a sync that is not sent.
         *
         * @param reason One of the fixed reasons, such as {@link #ORGANIZATION_NOT_RESOLVED}.
         */
        void notSent(String reason) {

            write(ACTION_FAILURE, null, null, reason, 0);
        }

        private void write(String action, Integer statusCode, String errorCode, String errorType, int attempts) {

            // One record per call, with the first outcome. An error when the response is closed after the outcome
            // does not write a second record.
            if (written) {
                return;
            }
            written = true;
            try {
                Map<String, Object> recordData = new LinkedHashMap<>(data);
                recordData.put(ATTEMPTS, attempts);
                if (statusCode != null) {
                    recordData.put(HTTP_STATUS, statusCode);
                }
                if (errorCode != null && ERROR_CODE_PATTERN.matcher(errorCode).matches()) {
                    recordData.put(ERROR_CODE, errorCode);
                }
                if (errorType != null) {
                    recordData.put(ERROR_TYPE, errorType);
                }
                String initiatorId = resolveInitiatorId();
                AuditLog.AuditLogBuilder auditLogBuilder = new AuditLog.AuditLogBuilder(initiatorId,
                        LoggerUtils.getInitiatorType(initiatorId), resolveTargetId(), targetType, action)
                        .data(recordData);
                LoggerUtils.triggerAuditLogEvent(auditLogBuilder);
            } catch (RuntimeException e) {
                // The audit record must not change the result of the sync or of the operation that sent it.
                log.debug("Could not write the audit record of a CDD sync.", e);
            }
        }

        private String resolveTargetId() {

            if (StringUtils.isNotBlank(targetId)) {
                return targetId;
            }
            String orgId = resolveOrganizationId(tenant);
            return StringUtils.isNotBlank(orgId) ? orgId : StringUtils.defaultIfBlank(tenant, "unknown");
        }

        private void putIfNotBlank(String key, String value) {

            if (StringUtils.isNotBlank(value)) {
                data.put(key, value);
            }
        }
    }

    /**
     * The initiator is the user ID of the authenticated user of the request, as in the other audit records of the
     * Identity Server, or System when there is none, such as for a sign-in or an organization sync. The user ID is
     * not looked up in the user store, as the sync can run on the sign-in path.
     */
    private static String resolveInitiatorId() {

        String userId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getUserId();
        return StringUtils.isNotBlank(userId) ? userId : LoggerUtils.Initiator.System.name();
    }

    private static String resolveOrganizationId(String tenant) {

        OrganizationManager organizationManager = CDSClientDataHolder.getInstance().getOrganizationManager();
        if (organizationManager == null || StringUtils.isBlank(tenant)) {
            return null;
        }
        try {
            return organizationManager.resolveOrganizationId(tenant);
        } catch (OrganizationManagementException e) {
            if (log.isDebugEnabled()) {
                log.debug("Could not resolve the organization of tenant: " + Utils.sanitizeForLog(tenant) +
                        " for the audit record of a CDD sync. The tenant domain is the target.", e);
            }
            return null;
        }
    }
}
