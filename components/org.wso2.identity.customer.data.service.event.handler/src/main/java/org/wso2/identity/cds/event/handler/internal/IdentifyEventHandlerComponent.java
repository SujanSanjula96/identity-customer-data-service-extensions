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

package org.wso2.identity.cds.event.handler.internal;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.wso2.carbon.identity.event.handler.AbstractEventHandler;
import org.wso2.identity.cds.config.mgt.CDSConfigService;
import org.wso2.identity.cds.event.handler.ClaimEventHandler;
import org.wso2.identity.cds.event.handler.IdentityEventHandler;
import org.wso2.identity.cds.event.handler.OrganizationEventHandler;

/**
 * OSGi component that registers the CDS IdentifyEventHandler.
 */
@Component(name = "org.wso2.identity.cds.event.handler", immediate = true)
public class IdentifyEventHandlerComponent {

    private static final Log log = LogFactory.getLog(IdentifyEventHandlerComponent.class);

    @Activate
    protected void activate(ComponentContext ctx) {

        IdentityEventHandler identityEventHandler = new IdentityEventHandler();
        ctx.getBundleContext().registerService(AbstractEventHandler.class.getName(), identityEventHandler, null);
        ClaimEventHandler claimEventHandler = new ClaimEventHandler();
        ctx.getBundleContext().registerService(AbstractEventHandler.class.getName(), claimEventHandler, null);
        OrganizationEventHandler organizationEventHandler = new OrganizationEventHandler();
        ctx.getBundleContext().registerService(AbstractEventHandler.class.getName(), organizationEventHandler, null);
        log.info("[CDD-ACTIVATE] CDD EventHandlers activated successfully.");
    }

    @Deactivate
    protected void deactivate(ComponentContext ctx) {

        if (log.isDebugEnabled()) {
            log.debug("CDD EventHandlers deactivated.");
        }
    }

    @Reference(
            name = "cds.config.service",
            service = CDSConfigService.class,
            cardinality = ReferenceCardinality.MANDATORY,
            policy = ReferencePolicy.DYNAMIC,
            unbind = "unsetCDSConfigService")
    protected void setCDSConfigService(CDSConfigService cdsConfigService) {

        EventHandlerDataHolder.setCDSConfigService(cdsConfigService);
        log.info("[CDD-ACTIVATE] CDD EventHandlers: CDSConfigService is bound: " + describe(cdsConfigService));
    }

    protected void unsetCDSConfigService(CDSConfigService cdsConfigService) {

        EventHandlerDataHolder.setCDSConfigService(null);
        log.info("[CDD-ACTIVATE] CDD EventHandlers: CDSConfigService is unbound: " + describe(cdsConfigService));
    }

    private static String describe(Object service) {

        return service == null ? "null" :
                service.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(service));
    }
}
