package com.tokyoxpa3.socksclient

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiGatewayTest {

    @Test
    fun picksIpv4GatewayFromDefaultRoute() {
        val routes = listOf(
            GatewayRoute(isDefault = false, hasGateway = true, gatewayHost = "192.168.1.254"),
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "192.168.1.1")
        )
        assertEquals("192.168.1.1", WifiGateway.pickIpv4(routes))
    }

    @Test
    fun picksHotspotGateway() {
        val routes = listOf(
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "10.186.24.218")
        )
        assertEquals("10.186.24.218", WifiGateway.pickIpv4(routes))
    }

    @Test
    fun skipsIpv6GatewayOnDefaultRoute() {
        val routes = listOf(
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "fe80::1"),
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "192.168.43.1")
        )
        assertEquals("192.168.43.1", WifiGateway.pickIpv4(routes))
    }

    @Test
    fun skipsRoutesWithoutGatewayOrNonDefault() {
        val routes = listOf(
            GatewayRoute(isDefault = true, hasGateway = false, gatewayHost = "192.168.1.1"),
            GatewayRoute(isDefault = false, hasGateway = true, gatewayHost = "192.168.1.1")
        )
        assertNull(WifiGateway.pickIpv4(routes))
    }

    @Test
    fun rejectsUnspecifiedAndLinkLocalGateways() {
        val routes = listOf(
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "0.0.0.0"),
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "169.254.10.20"),
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = "not-an-ip"),
            GatewayRoute(isDefault = true, hasGateway = true, gatewayHost = null)
        )
        assertNull(WifiGateway.pickIpv4(routes))
    }

    @Test
    fun isUsableIpv4AcceptsPrivateAddresses() {
        assertTrue(WifiGateway.isUsableIpv4("192.168.1.1"))
        assertTrue(WifiGateway.isUsableIpv4("10.186.24.218"))
        assertTrue(WifiGateway.isUsableIpv4("172.20.10.1"))
        assertFalse(WifiGateway.isUsableIpv4("192.168.1.1 "))
        assertFalse(WifiGateway.isUsableIpv4("fe80::1"))
        assertFalse(WifiGateway.isUsableIpv4(""))
        assertFalse(WifiGateway.isUsableIpv4(null))
    }
}
