/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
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

package org.wso2.identity.cds.event.handler;

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.core.ThreadLocalAwareThreadPoolExecutor;
import org.wso2.carbon.identity.core.bean.context.MessageContext;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.event.IdentityEventException;
import org.wso2.carbon.identity.event.event.Event;
import org.wso2.carbon.identity.event.handler.AbstractEventHandler;
import org.wso2.carbon.identity.organization.management.service.model.Organization;
import org.wso2.identity.cds.client.CDSClient;
import org.wso2.identity.cds.client.SyncFailureLog;
import org.wso2.identity.cds.client.Utils;
import org.wso2.identity.cds.config.mgt.CDSConfigService;
import org.wso2.identity.cds.config.mgt.exception.CDSConfigMgtException;
import org.wso2.identity.cds.event.handler.internal.EventHandlerDataHolder;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.wso2.identity.cds.event.handler.Constants.EVENT_PROP_ORGANIZATION;
import static org.wso2.identity.cds.event.handler.Constants.EVENT_PROP_ORGANIZATION_ID;
import static org.wso2.identity.cds.event.handler.Constants.ORGANIZATION_EVENT_HANDLER_PRIORITY;
import static org.wso2.identity.cds.event.handler.Constants.ORG_CREATED;
import static org.wso2.identity.cds.event.handler.Constants.ORG_DELETED;
import static org.wso2.identity.cds.event.handler.Constants.ORG_ID;
import static org.wso2.identity.cds.event.handler.Constants.ORG_UPDATED;
import static org.wso2.identity.cds.event.handler.Constants.POST_ADD_ORGANIZATION;
import static org.wso2.identity.cds.event.handler.Constants.POST_DELETE_ORGANIZATION;
import static org.wso2.identity.cds.event.handler.Constants.POST_PATCH_ORGANIZATION;
import static org.wso2.identity.cds.event.handler.Constants.POST_UPDATE_ORGANIZATION;

/**
 * Pushes organization lifecycle events to CDS, so that CDS provisions a new sub organization and removes a deleted
 * one. The payload names only the event and the organization ID. CDS reads the organization details from the
 * organization management API, so the payload does not depend on the IS organization model.
 */
public class OrganizationEventHandler extends AbstractEventHandler {

    private static final Log LOG = LogFactory.getLog(OrganizationEventHandler.class);

    private static final int SYNC_THREADS = 3;

    // The call to CDS runs on this executor, so the organization operation does not wait for CDS. Each call runs with
    // the log context (MDC) of the request that sent it: its correlation ID, tenant and application. A plain pool
    // thread would keep the log context of the request that created the thread, and log the sync under it.
    private final Executor executor;

    public OrganizationEventHandler() {

        this(new ThreadLocalAwareThreadPoolExecutor(SYNC_THREADS, SYNC_THREADS, 0L, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>()));
    }

    OrganizationEventHandler(Executor executor) {

        this.executor = executor;
    }

    @Override
    public void handleEvent(Event event) throws IdentityEventException {

        String cdsEvent = toCdsEvent(event.getEventName());
        if (cdsEvent == null) {
            return;
        }
        String tenantDomain = IdentityTenantUtil.getTenantDomainFromContext();
        String orgId = resolveOrganizationId(event.getEventProperties());
        LOG.info("[CDD-ORG-SYNC] Received event: " + event.getEventName() + ", org: " + orgId + ", tenant: " +
                tenantDomain);
        if (!isCDSEnabled(tenantDomain, cdsEvent, orgId)) {
            LOG.info("[CDD-ORG-SYNC] Not sent: CDD is not enabled. org: " + orgId + ", tenant: " + tenantDomain);
            return;
        }
        if (StringUtils.isBlank(orgId)) {
            LOG.info("[CDD-ORG-SYNC] Not sent: the event has no org ID. tenant: " + tenantDomain);
            if (LOG.isDebugEnabled()) {
                LOG.debug("Skipping the CDD organization sync of event " +
                        Utils.sanitizeForLog(event.getEventName()) + ", as the event has no organization ID.");
            }
            return;
        }
        Map<String, Object> payload = new HashMap<>();
        payload.put(Constants.EVENT, cdsEvent);
        payload.put(ORG_ID, orgId);
        if (LOG.isDebugEnabled()) {
            LOG.debug("Sending organization event " + cdsEvent + " for organization " + Utils.sanitizeForLog(orgId)
                    + " to CDD through tenant " + Utils.sanitizeForLog(tenantDomain));
        }
        LOG.info("[CDD-ORG-SYNC] Queued to send to CDD. org: " + orgId + ", tenant: " + tenantDomain);
        executor.execute(() -> CDSClient.triggerOrganizationSync(payload, tenantDomain));
    }

    static String toCdsEvent(String eventName) {

        if (POST_ADD_ORGANIZATION.equals(eventName)) {
            return ORG_CREATED;
        }
        if (POST_UPDATE_ORGANIZATION.equals(eventName) || POST_PATCH_ORGANIZATION.equals(eventName)) {
            return ORG_UPDATED;
        }
        if (POST_DELETE_ORGANIZATION.equals(eventName)) {
            return ORG_DELETED;
        }
        return null;
    }

    /**
     * Reads the organization ID from the ORGANIZATION_ID property, or from the ORGANIZATION object. The add event
     * has only the object.
     */
    static String resolveOrganizationId(Map<String, Object> properties) {

        if (properties == null) {
            return null;
        }
        Object id = properties.get(EVENT_PROP_ORGANIZATION_ID);
        if (id instanceof String && StringUtils.isNotBlank((String) id)) {
            return (String) id;
        }
        Object organization = properties.get(EVENT_PROP_ORGANIZATION);
        if (organization instanceof Organization) {
            return ((Organization) organization).getId();
        }
        return null;
    }

    /**
     * CDS is enabled for the tenant only when it is enabled for the server and in the CDS config of the tenant.
     * The CDS config service reads the config of the root organization for a sub organization.
     */
    private boolean isCDSEnabled(String tenantDomain, String cdsEvent, String orgId) {

        CDSConfigService cdsConfigService = EventHandlerDataHolder.getCDSConfigService();
        if (cdsConfigService == null) {
            LOG.info("[CDD-ORG-SYNC] CDD config service is null.");
            return false;
        }
        LOG.info("[CDD-ORG-SYNC] CDD config service: " + cdsConfigService.getClass().getName() + "@" +
                Integer.toHexString(System.identityHashCode(cdsConfigService)));
        try {
            boolean tenantEnabled = cdsConfigService.isCDSEnabled(tenantDomain);
            LOG.info("[CDD-ORG-SYNC] Server CDD enable: " + Utils.isCDSEnabled() + ", tenant CDD enabled: " +
                    tenantEnabled + ", tenant: " + tenantDomain);
            return tenantEnabled;
        } catch (CDSConfigMgtException e) {
            SyncFailureLog.organizationSyncFailed(LOG, tenantDomain, cdsEvent, orgId,
                    "The CDD config of the tenant cannot be read. " + SyncFailureLog.reasonOf(e), e);
            return false;
        }
    }

    @Override
    public int getPriority(MessageContext messageContext) {

        int priority = super.getPriority(messageContext);
        if (priority == -1) {
            priority = ORGANIZATION_EVENT_HANDLER_PRIORITY;
        }
        return priority;
    }

    @Override
    public String getName() {

        return "cds.organization.event.handler";
    }
}
