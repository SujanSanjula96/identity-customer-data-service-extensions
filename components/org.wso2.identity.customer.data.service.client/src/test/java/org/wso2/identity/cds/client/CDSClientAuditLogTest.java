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

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementServerException;
import org.wso2.carbon.utils.AuditLog;
import org.wso2.identity.cds.client.exception.CDSClientException;
import org.wso2.identity.cds.client.exception.CDSServerException;
import org.wso2.identity.cds.client.internal.CDSClientDataHolder;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.AUTHENTICATION_SUCCESS;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_ADD_USER;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_DELETE_USER_WITH_ID;
import static org.wso2.carbon.identity.event.IdentityEventConstants.Event.POST_SET_USER_CLAIM_VALUES_WITH_ID;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ACTION_FAILURE;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ACTION_SKIPPED;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ACTION_SUCCESS;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ATTEMPTS;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ENABLED;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ERROR_CODE;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.ERROR_TYPE;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.EVENT;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.HTTP_STATUS;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.SYNC;
import static org.wso2.identity.cds.client.CDSSyncAuditLogger.TENANT_DOMAIN;

/**
 * Tests that each call to CDS writes one audit record, with the outcome of its last attempt, and that the records
 * hold no personal data.
 */
public class CDSClientAuditLogTest {

    private static final String TENANT = "acme";
    private static final String ORG_ID = "4f5c0a9e-8a3d-4c1b-9e6f-2b7d1c0e3a55";
    private static final String SUB_ORG_ID = "9b2e7c41-0d6a-4f3e-8c15-6a4b2d9e1f70";
    private static final String USER_ID = "8a6e3c1f-6c1b-4d5e-9a3e-0e5c2b7d9f10";
    private static final String ADMIN_ID = "1c9d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f";
    private static final String USER_NAME = "alice.wonder";
    private static final String EMAIL = "alice@acme.example";
    private static final String PROFILE_COOKIE = "cds-cookie-6f1e2d3c";
    private static final String CLIENT_ID = "cds_client_id_7Hq2";
    private static final String CLIENT_SECRET = "cds_client_secret_Zp9w";
    private static final String CDS_REFUSED = "{\"code\":\"CDS-10001\",\"message\":\"Bad request for " + EMAIL +
            "\",\"description\":\"The claim value " + EMAIL + " is not valid.\"}";
    private static final String CDS_NOT_ENABLED = "{\"code\":\"CDS-16001\",\"message\":\"Not enabled\","
            + "\"description\":\"CDS is not enabled.\"}";
    private static final String CDS_NO_ENCRYPTION_KEY = "{\"code\":\"CDS-16004\",\"message\":\"Not configured\","
            + "\"description\":\"CDS has no encryption key.\"}";
    private static final String CDS_CODE_WITH_TEXT = "{\"code\":\"bad " + EMAIL + "\",\"message\":\"x\"}";

    private HttpServer fakeCds;
    private ExecutorService fakeCdsThreads;
    // The answers of the fake CDS, in order: an HTTP status and an optional body. 204 when none is left.
    private final Deque<String> answers = new ArrayDeque<>();
    private final AtomicInteger requests = new AtomicInteger();
    private final List<AuditLog> records = new ArrayList<>();
    private String cdsUrl;
    private MockedStatic<Utils> utils;
    private MockedStatic<IdentityUtil> identityUtil;
    private MockedStatic<OrganizationPathResolver> pathResolver;
    private MockedStatic<LoggerUtils> loggerUtils;
    private OrganizationManager organizationManager;

    @BeforeClass
    public void setUpCarbonHome() throws IOException {

        // The build sets the Carbon home for the tests. This is for a run outside the build.
        if (System.getProperty("carbon.home") == null) {
            System.setProperty("carbon.home", Files.createTempDirectory("carbon-home").toString());
        }
    }

    @BeforeMethod
    public void setUp() throws Exception {

        answers.clear();
        requests.set(0);
        records.clear();
        fakeCds = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        fakeCdsThreads = Executors.newCachedThreadPool();
        fakeCds.setExecutor(fakeCdsThreads);
        fakeCds.createContext("/", this::answer);
        fakeCds.start();
        cdsUrl = "http://127.0.0.1:" + fakeCds.getAddress().getPort();

        utils = mockStatic(Utils.class, Mockito.CALLS_REAL_METHODS);
        utils.when(Utils::getCDSServiceURL).thenAnswer(invocation -> cdsUrl);
        utils.when(Utils::getBase64EncodedCredentials).thenReturn("dXNlcjpwYXNz");
        identityUtil = mockStatic(IdentityUtil.class);
        identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn(null);
        pathResolver = mockStatic(OrganizationPathResolver.class);
        pathResolver.when(() -> OrganizationPathResolver.pathOf(TENANT)).thenReturn("/t/" + TENANT);
        loggerUtils = mockStatic(LoggerUtils.class, Mockito.CALLS_REAL_METHODS);
        loggerUtils.when(() -> LoggerUtils.triggerAuditLogEvent(any(AuditLog.AuditLogBuilder.class)))
                .thenAnswer(invocation -> {
                    records.add(((AuditLog.AuditLogBuilder) invocation.getArgument(0)).build());
                    return null;
                });
        organizationManager = mock(OrganizationManager.class);
        when(organizationManager.resolveOrganizationId(TENANT)).thenReturn(ORG_ID);
        CDSClientDataHolder.getInstance().setOrganizationManager(organizationManager);
        CDSHttpClient.reset();
    }

    @AfterMethod
    public void tearDown() {

        CDSHttpClient.reset();
        CDSClientDataHolder.getInstance().setOrganizationManager(null);
        loggerUtils.close();
        pathResolver.close();
        identityUtil.close();
        utils.close();
        fakeCds.stop(0);
        fakeCdsThreads.shutdownNow();
    }

    @Test
    public void testAUserSyncThatSucceedsWritesASuccessRecordForTheUser() {

        CDSClient.triggerIdentityDataSync(POST_ADD_USER, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SUCCESS);
        assertEquals(record.getInitiatorId(), LoggerUtils.Initiator.System.name());
        assertEquals(record.getInitiatorType(), LoggerUtils.Initiator.System.name());
        assertEquals(record.getTargetId(), USER_ID);
        assertEquals(record.getTargetType(), LoggerUtils.Target.User.name());
        Map<String, Object> data = record.getData();
        assertEquals(data.get(SYNC), "identity-data-sync");
        assertEquals(data.get(EVENT), POST_ADD_USER);
        assertEquals(data.get(TENANT_DOMAIN), TENANT);
        assertEquals(data.get(ATTEMPTS), 1);
        assertEquals(data.get(HTTP_STATUS), 204);
        assertNull(data.get(ERROR_CODE));
        assertNull(data.get(ERROR_TYPE));
    }

    @Test
    public void testAUserSyncThatSucceedsOnTheRetryWritesOneSuccessRecord() {

        answers.add("503");

        CDSClient.triggerProfileSync(POST_ADD_USER, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SUCCESS);
        assertEquals(record.getData().get(SYNC), "profile-sync");
        assertEquals(record.getData().get(ATTEMPTS), 2);
    }

    @Test
    public void testAUserSyncThatFailsTwiceWritesOneFailureRecordAfterTheRetry() {

        answers.add("503");
        answers.add("502");

        CDSClient.triggerIdentityDataSync(POST_DELETE_USER_WITH_ID, userPayload(), TENANT);

        assertEquals(requests.get(), CDSClient.USER_SYNC_MAX_ATTEMPTS);
        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getTargetId(), USER_ID);
        assertEquals(record.getData().get(EVENT), POST_DELETE_USER_WITH_ID);
        assertEquals(record.getData().get(ATTEMPTS), CDSClient.USER_SYNC_MAX_ATTEMPTS);
        assertEquals(record.getData().get(HTTP_STATUS), 502);
    }

    @Test
    public void testAUserSyncWithoutAResponseWritesTheErrorTypeOnly() throws IOException {

        try (ServerSocket closed = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            cdsUrl = "http://127.0.0.1:" + closed.getLocalPort();
        }

        CDSClient.triggerIdentityDataSync(POST_SET_USER_CLAIM_VALUES_WITH_ID, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getData().get(ATTEMPTS), CDSClient.USER_SYNC_MAX_ATTEMPTS);
        assertEquals(record.getData().get(ERROR_TYPE), "HttpHostConnectException");
        assertNull(record.getData().get(HTTP_STATUS));
    }

    @Test
    public void testAUserSyncThatCDSRefusesWritesAFailureRecordWithTheCodeOnly() {

        answers.add("400 " + CDS_REFUSED);

        CDSClient.triggerIdentityDataSync(POST_SET_USER_CLAIM_VALUES_WITH_ID, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getData().get(ATTEMPTS), 1);
        assertEquals(record.getData().get(HTTP_STATUS), 400);
        assertEquals(record.getData().get(ERROR_CODE), "CDS-10001");
        assertNoPersonalData(record);
    }

    @Test
    public void testAUserSyncForAnOrganizationWithoutCDSWritesASkippedRecord() {

        answers.add("400 " + CDS_NOT_ENABLED);

        CDSClient.triggerIdentityDataSync(POST_ADD_USER, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SKIPPED);
        assertEquals(record.getData().get(ERROR_CODE), "CDS-16001");
    }

    @Test
    public void testASignInSyncThatFailsWritesOneFailureRecordAfterOneAttempt() {

        answers.add("500");
        Map<String, Object> payload = userPayload();
        payload.put("profileCookie", PROFILE_COOKIE);

        CDSClient.triggerIdentityDataSync(AUTHENTICATION_SUCCESS, payload, TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getTargetId(), USER_ID);
        assertEquals(record.getData().get(EVENT), AUTHENTICATION_SUCCESS);
        assertEquals(record.getData().get(ATTEMPTS), 1);
        assertEquals(record.getData().get(HTTP_STATUS), 500);
        assertNoPersonalData(record);
    }

    @Test
    public void testAnErrorCodeThatIsNotACodeIsNotRecorded() {

        answers.add("500 " + CDS_CODE_WITH_TEXT);

        CDSClient.triggerIdentityDataSync(AUTHENTICATION_SUCCESS, userPayload(), TENANT);

        AuditLog record = onlyRecord();
        assertNull(record.getData().get(ERROR_CODE));
        assertNoPersonalData(record);
    }

    @Test
    public void testAnOrganizationSyncTargetsTheOrganizationOfTheEvent() {

        Map<String, Object> payload = new HashMap<>();
        payload.put("event", "ORG_DELETED");
        payload.put("org_id", SUB_ORG_ID);

        CDSClient.triggerOrganizationSync(payload, TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SUCCESS);
        assertEquals(record.getTargetId(), SUB_ORG_ID);
        assertEquals(record.getTargetType(), LoggerUtils.Target.Organization.name());
        assertEquals(record.getData().get(SYNC), "organization-sync");
        assertEquals(record.getData().get(EVENT), "ORG_DELETED");
    }

    @Test
    public void testASchemaSyncTargetsTheOrganizationOfTheTenant() {

        answers.add("503");
        Map<String, Object> payload = new HashMap<>();
        payload.put("event", "POST_UPDATE_LOCAL_CLAIM");
        payload.put("orgHandle", TENANT);

        CDSClient.triggerProfileSchemasync(payload, TENANT);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getTargetId(), ORG_ID);
        assertEquals(record.getTargetType(), LoggerUtils.Target.Organization.name());
        assertEquals(record.getData().get(SYNC), "profile-schema-sync");
        assertEquals(record.getData().get(EVENT), "POST_UPDATE_LOCAL_CLAIM");
        assertEquals(record.getData().get(HTTP_STATUS), 503);
    }

    @Test
    public void testTheTenantDomainIsTheTargetWhenTheOrganizationCannotBeResolved() throws Exception {

        when(organizationManager.resolveOrganizationId(TENANT))
                .thenThrow(new OrganizationManagementServerException("not resolved"));

        CDSClient.triggerProfileSchemasync(new HashMap<>(), TENANT);

        assertEquals(onlyRecord().getTargetId(), TENANT);
    }

    @Test
    public void testASyncThatIsNotSentWritesAFailureRecord() {

        pathResolver.when(() -> OrganizationPathResolver.pathOf(TENANT))
                .thenThrow(new OrganizationManagementServerException("not resolved"));

        CDSClient.triggerIdentityDataSync(POST_ADD_USER, userPayload(), TENANT);

        assertEquals(requests.get(), 0);
        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getData().get(ATTEMPTS), 0);
        assertEquals(record.getData().get(ERROR_TYPE), CDSSyncAuditLogger.ORGANIZATION_NOT_RESOLVED);
    }

    @Test
    public void testAConfigSyncWritesItsOutcome() throws Exception {

        answers.add("200");
        CDSClient.updateCDSConfig(TENANT, true);

        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SUCCESS);
        assertEquals(record.getTargetId(), ORG_ID);
        assertEquals(record.getTargetType(), LoggerUtils.Target.Organization.name());
        assertEquals(record.getData().get(SYNC), "config-sync");
        assertEquals(record.getData().get(ENABLED), true);
        assertEquals(record.getData().get(HTTP_STATUS), 200);

        records.clear();
        answers.add("400 " + CDS_REFUSED);
        assertThrows(CDSClientException.class, () -> CDSClient.updateCDSConfig(TENANT, false));

        record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getData().get(ENABLED), false);
        assertEquals(record.getData().get(ERROR_CODE), "CDS-10001");
        assertNoPersonalData(record);
    }

    @Test
    public void testAConfigSyncWithoutCDSConfiguredWritesAFailureRecord() {

        cdsUrl = null;

        assertThrows(CDSServerException.class, () -> CDSClient.updateCDSConfig(TENANT, true));

        assertEquals(requests.get(), 0);
        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertEquals(record.getData().get(ERROR_TYPE), CDSSyncAuditLogger.NOT_CONFIGURED);
    }

    @Test
    public void testAServiceCredentialsSyncWritesItsOutcomeWithoutTheCredentials() throws Exception {

        answers.add("204");
        assertTrue(CDSClient.syncServiceCredentials(TENANT, ORG_ID, CLIENT_ID, CLIENT_SECRET));
        AuditLog record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SUCCESS);
        assertEquals(record.getTargetId(), ORG_ID);
        assertEquals(record.getData().get(SYNC), "service-credentials-sync");
        assertEquals(record.getData().get(EVENT), "SERVICE_CREDENTIALS_UPDATED");
        assertNoPersonalData(record);

        records.clear();
        answers.add("404");
        assertFalse(CDSClient.syncServiceCredentials(TENANT, ORG_ID, CLIENT_ID, CLIENT_SECRET));
        record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SKIPPED);
        assertEquals(record.getData().get(HTTP_STATUS), 404);

        records.clear();
        answers.add("400 " + CDS_NO_ENCRYPTION_KEY);
        assertFalse(CDSClient.syncServiceCredentials(TENANT, ORG_ID, CLIENT_ID, CLIENT_SECRET));
        record = onlyRecord();
        assertEquals(record.getAction(), ACTION_SKIPPED);
        assertEquals(record.getData().get(ERROR_CODE), "CDS-16004");

        records.clear();
        answers.add("500");
        assertThrows(CDSServerException.class,
                () -> CDSClient.syncServiceCredentials(TENANT, ORG_ID, CLIENT_ID, CLIENT_SECRET));
        record = onlyRecord();
        assertEquals(record.getAction(), ACTION_FAILURE);
        assertNoPersonalData(record);
    }

    @Test
    public void testTheInitiatorIsTheAuthenticatedUserOfTheRequest() {

        PrivilegedCarbonContext carbonContext = mock(PrivilegedCarbonContext.class);
        when(carbonContext.getUserId()).thenReturn(ADMIN_ID);
        when(carbonContext.getUsername()).thenReturn(USER_NAME);
        try (MockedStatic<PrivilegedCarbonContext> carbonContextStatic = mockStatic(PrivilegedCarbonContext.class)) {
            carbonContextStatic.when(PrivilegedCarbonContext::getThreadLocalCarbonContext).thenReturn(carbonContext);

            CDSClient.triggerIdentityDataSync(POST_DELETE_USER_WITH_ID, userPayload(), TENANT);
        }

        AuditLog record = onlyRecord();
        assertEquals(record.getInitiatorId(), ADMIN_ID);
        assertEquals(record.getInitiatorType(), LoggerUtils.Initiator.User.name());
        assertNoPersonalData(record);
    }

    @Test
    public void testARecordThatCannotBeWrittenDoesNotChangeTheSync() {

        loggerUtils.when(() -> LoggerUtils.triggerAuditLogEvent(any(AuditLog.AuditLogBuilder.class)))
                .thenThrow(new IllegalStateException("The audit log cannot be written."));

        CDSClient.triggerIdentityDataSync(POST_ADD_USER, userPayload(), TENANT);

        assertEquals(requests.get(), 1);
    }

    @Test
    public void testTheV1FormatOfARecordHoldsNoPersonalData() {

        answers.add("400 " + CDS_REFUSED);
        Map<String, Object> payload = userPayload();
        payload.put("profileCookie", PROFILE_COOKIE);

        CDSClient.triggerIdentityDataSync(POST_ADD_USER, payload, TENANT);

        // The line that LoggerUtils writes when the v2 audit logs are off.
        AuditLog record = onlyRecord();
        String v1Line = String.format("Initiator : %s | Action : %s | Target : %s | Data : { %s } | Result : %s ",
                record.getInitiatorId(), record.getAction(), record.getTargetId(),
                new Gson().toJson(record.getData()), "Success");
        assertTrue(v1Line.contains("Action : " + ACTION_FAILURE), v1Line);
        assertTrue(v1Line.contains("Target : " + USER_ID), v1Line);
        assertNoPersonalData(v1Line);
    }

    private AuditLog onlyRecord() {

        assertEquals(records.size(), 1, "Expected one audit record: " + records.size());
        return records.get(0);
    }

    private static void assertNoPersonalData(AuditLog record) {

        assertNoPersonalData(new Gson().toJson(record));
    }

    private static void assertNoPersonalData(String text) {

        for (String value : new String[]{EMAIL, USER_NAME, PROFILE_COOKIE, CLIENT_ID, CLIENT_SECRET, "claims",
                "Bad request", "is not valid"}) {
            assertFalse(text.contains(value), "The audit record holds " + value + ": " + text);
        }
    }

    private Map<String, Object> userPayload() {

        Map<String, Object> claims = new HashMap<>();
        claims.put("http://wso2.org/claims/emailaddress", EMAIL);
        claims.put("http://wso2.org/claims/username", USER_NAME);
        Map<String, Object> payload = new HashMap<>();
        payload.put("userId", USER_ID);
        payload.put("claims", claims);
        payload.put("orgHandle", TENANT);
        return payload;
    }

    private void answer(HttpExchange exchange) throws IOException {

        requests.incrementAndGet();
        exchange.getRequestBody().readAllBytes();
        String next;
        synchronized (answers) {
            next = answers.isEmpty() ? "204" : answers.poll();
        }
        String[] parts = next.split(" ", 2);
        int status = Integer.parseInt(parts[0]);
        byte[] body = parts.length > 1 ? parts[1].getBytes(StandardCharsets.UTF_8) : new byte[0];
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }
        exchange.close();
    }
}
