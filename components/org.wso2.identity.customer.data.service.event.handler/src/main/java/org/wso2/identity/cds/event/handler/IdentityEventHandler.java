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

package org.wso2.identity.cds.event.handler;

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.core.context.IdentityContext;
import org.wso2.carbon.identity.core.context.model.AnonymousUser;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.IdentityEventException;
import org.wso2.carbon.identity.event.event.Event;
import org.wso2.carbon.identity.event.handler.AbstractEventHandler;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.user.core.UserStoreException;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.identity.cds.client.CDSClient;
import org.wso2.identity.cds.config.mgt.CDSConfigService;
import org.wso2.identity.cds.config.mgt.exception.CDSConfigMgtException;
import org.wso2.identity.cds.event.handler.internal.EventHandlerDataHolder;

import java.util.HashMap;
import java.util.Map;

import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_ADD_USER;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_DELETE_USER_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_SET_USER_CLAIM_VALUES_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_SET_USER_CLAIM_VALUE_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.EventProperty.USER_STORE_MANAGER;
import static org.wso2.identity.cds.event.handler.Constants.CLAIMS;
import static org.wso2.identity.cds.event.handler.Constants.MANAGED_ORGANIZATION_CLAIM;
import static org.wso2.identity.cds.event.handler.Constants.ORG_HANDLE;
import static org.wso2.identity.cds.event.handler.Constants.PROCESS_ADD_SHARED_USER;
import static org.wso2.identity.cds.event.handler.Constants.PROFILE_COOKIE;
import static org.wso2.identity.cds.event.handler.Constants.TENANT_DOMAIN;
import static org.wso2.identity.cds.event.handler.Constants.USER_CLAIMS_PROPERTY;
import static org.wso2.identity.cds.event.handler.Constants.USER_ID;
import static org.wso2.identity.cds.event.handler.Constants.USER_ID_CLAIM;
import static org.wso2.identity.cds.event.handler.Constants.USER_ID_PROPERTY;
import static org.wso2.identity.cds.event.handler.Constants.WSO2_CLAIMS_DIALECT;

/**
 * This class handles identity events and triggers profile syncs with the Customer Data Management Service.
 */
public class IdentityEventHandler extends AbstractEventHandler {

    private static final Log LOG = LogFactory.getLog(IdentityEventHandler.class);

    @Override
    public void handleEvent(Event event) throws IdentityEventException {

        Map<String, Object> properties = event.getEventProperties();
        if (properties == null || !isCDSEnabled((String) properties.get(TENANT_DOMAIN))) {
            return;
        }
        String eventName = event.getEventName();
        if (isSharedUserEvent(eventName, properties)) {
            return;
        }
        if (POST_ADD_USER.equals(eventName)) {
            try {
                Map<String, Object> userClaims = (Map<String, Object>) properties.get(USER_CLAIMS_PROPERTY);
                if (userClaims == null || userClaims.isEmpty()) {
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("No USER_CLAIMS found in event properties.");
                    }
                    return;
                }

                // Filter userClaims to only include keys that start with "http://wso2.org/claims/"
                Map<String, Object> filteredUserClaims = userClaims.entrySet().stream()
                        .filter(entry -> entry.getKey().startsWith(WSO2_CLAIMS_DIALECT))
                        .collect(HashMap::new, (m, e) ->
                                m.put(e.getKey(), e.getValue()), HashMap::putAll);

                if (filteredUserClaims.isEmpty()) {
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("No WSO2 claims found in USER_CLAIMS.");
                    }
                    return;
                }

                String profileCookie = resolveAnonymousProfileTracker();
                String userId = (String) filteredUserClaims.get(USER_ID_CLAIM);
                Map<String, Object> profileSyncPayload = new HashMap<>();
                profileSyncPayload.put(PROFILE_COOKIE, profileCookie);
                profileSyncPayload.put(USER_ID, userId);
                profileSyncPayload.put(CLAIMS, new HashMap<>(filteredUserClaims));
                profileSyncPayload.put(ORG_HANDLE, properties.get(TENANT_DOMAIN));
                String tenant = (String) properties.get(TENANT_DOMAIN);
                if (profileCookie == null || profileCookie.isEmpty()) {
                    CDSClient.triggerProfileSync(POST_ADD_USER, profileSyncPayload, tenant);
                    return;
                } else {
                    CDSClient.triggerIdentityDataSync(eventName, profileSyncPayload, tenant);
                }
            } catch (Exception e) {
                LOG.debug("Error handling event for CDD sync.", e);
            }
        }

        if (POST_SET_USER_CLAIM_VALUES_WITH_ID.equals(eventName) ||
                POST_SET_USER_CLAIM_VALUE_WITH_ID.equals(eventName)) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> userClaims = (Map<String, Object>) properties.get(USER_CLAIMS_PROPERTY);

                if (userClaims != null) {
                    if (userClaims.isEmpty()) {
                        throw new IdentityEventException("No USER_CLAIMS found in event properties.");
                    }

                    String userId = properties.get(USER_ID_PROPERTY).toString();
                    // Filter userClaims to only include keys that start with "http://wso2.org/claims/"
                    Map<String, Object> filteredUserClaims = userClaims.entrySet().stream()
                            .filter(entry -> entry.getKey().startsWith(WSO2_CLAIMS_DIALECT))
                            .collect(HashMap::new, (m, e) -> m.put(e.getKey(), e.getValue()), HashMap::putAll);

                    Map<String, Object> profileSyncPayload = new HashMap<>();
                    profileSyncPayload.put(USER_ID, userId);
                    profileSyncPayload.put(CLAIMS, new HashMap<>(filteredUserClaims));
                    profileSyncPayload.put(ORG_HANDLE, properties.get(TENANT_DOMAIN));
                    String tenant = (String) properties.get(TENANT_DOMAIN);
                    CDSClient.triggerIdentityDataSync(eventName, profileSyncPayload, tenant);
                }

            } catch (Exception e) {
                LOG.debug("Error handling event for CDD sync.", e);
            }
        }

        if (POST_DELETE_USER_WITH_ID.equals(eventName)) {
            try {
            String userId = properties.get(USER_ID_PROPERTY).toString();
            Map<String, Object> profileSyncPayload = new HashMap<>();
            profileSyncPayload.put(USER_ID, userId);
            profileSyncPayload.put(ORG_HANDLE, properties.get(TENANT_DOMAIN));
            String tenant = (String) properties.get(TENANT_DOMAIN);
            CDSClient.triggerIdentityDataSync(eventName, profileSyncPayload, tenant);
            } catch (Exception e) {
                LOG.debug("Error handling event for CDD sync.", e);
            }
        }
    }

    @Override
    public String getName() {
        return "cds.identity.event.handler";
    }

    /**
     * Resolves the anonymous profile tracker of the user that is being added, from the anonymous user in the
     * identity context.
     *
     * @return The anonymous profile tracker, or null if it is not available.
     */
    private String resolveAnonymousProfileTracker() {

        AnonymousUser anonymousUser = IdentityContext.getThreadLocalIdentityContext().getAnonymousUser();
        if (anonymousUser == null || StringUtils.isBlank(anonymousUser.getAnonymousProfileTracker())) {
            return null;
        }
        if (LOG.isDebugEnabled()) {
            LOG.debug("Resolved the anonymous profile tracker from the anonymous user in the identity context.");
        }
        return anonymousUser.getAnonymousProfileTracker();
    }

    /**
     * A shared user is the copy of a user of an ancestor organization, so CDS does not keep a profile for it. The
     * Identity Server adds a shared user while the processAddSharedUser thread local property is set, and marks it
     * with the managedOrg claim. The claim is stored only after the user is added, so the add event is recognized
     * by the property, and a later claim update by the claim.
     *
     * @param eventName  Name of the event.
     * @param properties Properties of the event.
     * @return True if the event is about a shared user.
     */
    private boolean isSharedUserEvent(String eventName, Map<String, Object> properties) {

        if (Boolean.parseBoolean(String.valueOf(IdentityUtil.threadLocalProperties.get()
                .get(PROCESS_ADD_SHARED_USER)))) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Skipping the CDD sync of event " + eventName + ", as a shared user is being added.");
            }
            return true;
        }
        if (!POST_SET_USER_CLAIM_VALUES_WITH_ID.equals(eventName) &&
                !POST_SET_USER_CLAIM_VALUE_WITH_ID.equals(eventName)) {
            return false;
        }
        Object userId = properties.get(USER_ID_PROPERTY);
        String tenantDomain = (String) properties.get(TENANT_DOMAIN);
        if (userId == null || !isOrganization(tenantDomain)) {
            // Only an organization below the root has shared users.
            return false;
        }
        if (StringUtils.isBlank(getManagedOrganization(properties.get(USER_STORE_MANAGER), userId.toString()))) {
            return false;
        }
        if (LOG.isDebugEnabled()) {
            LOG.debug("Skipping the CDD sync of event " + eventName + " for the shared user: " + userId +
                    " of tenant: " + tenantDomain);
        }
        return true;
    }

    private boolean isOrganization(String tenantDomain) {

        if (StringUtils.isBlank(tenantDomain)) {
            return false;
        }
        try {
            return OrganizationManagementUtil.isOrganization(tenantDomain);
        } catch (OrganizationManagementException e) {
            LOG.debug("Could not check whether tenant: " + tenantDomain + " is an organization.", e);
            return false;
        }
    }

    /**
     * Read the managedOrg claim of the user, as the Identity Server does to identify a shared user.
     */
    private String getManagedOrganization(Object userStoreManager, String userId) {

        if (!(userStoreManager instanceof AbstractUserStoreManager)) {
            return null;
        }
        try {
            Map<String, String> claims = ((AbstractUserStoreManager) userStoreManager)
                    .getUserClaimValuesWithID(userId, new String[]{MANAGED_ORGANIZATION_CLAIM}, null);
            return claims == null ? null : claims.get(MANAGED_ORGANIZATION_CLAIM);
        } catch (UserStoreException e) {
            LOG.debug("Could not read the managed organization of user: " + userId, e);
            return null;
        }
    }

    private boolean isCDSEnabled(String tenantDomain) {

        CDSConfigService cdsConfigService = EventHandlerDataHolder.getCDSConfigService();
        if (cdsConfigService == null) {
            return false;
        }
        try {
            return cdsConfigService.isCDSEnabled(tenantDomain);
        } catch (CDSConfigMgtException e) {
            LOG.warn(e.getMessage() + ". CDD is not enabled for the tenant.", e);
            return false;
        }
    }
}
