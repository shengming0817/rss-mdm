//! Tenant-bound target qualification over host-loaded network and trust material.
use crate as webhooks;
use crate::{
    Error,
    model::*,
    transport::{AuthorizedTarget, NetworkAccess, SigningKey, SigningKeys, TrustRoots},
};
use rss_request_context::TenantId;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::{collections::BTreeMap, net::SocketAddr};
use uuid::Uuid;
pub struct Network {
    pub tenant: Uuid,
    pub reference: String,
    pub hostname: String,
    pub port: u16,
    pub addresses: Vec<SocketAddr>,
    pub cidrs: Vec<ipnet::IpNet>,
    pub roots: Vec<Vec<u8>>,
}
pub(crate) struct Policy {
    pub network: Network,
    pub digest: String,
    trust: TrustRoots,
}
pub struct Policies {
    networks: BTreeMap<(Uuid, String), Policy>,
}
impl Policies {
    pub fn compile(inputs: Vec<Network>) -> Result<Self, Error> {
        let mut networks = BTreeMap::new();
        for mut network in inputs {
            if network.tenant.is_nil()
                || network.reference.is_empty()
                || network.hostname.is_empty()
                || network.port == 0
                || network.addresses.iter().any(|a| a.port() != network.port)
                || network.addresses.len() > 16
            {
                return Err(Error::Invalid);
            }
            for address in &mut network.addresses {
                *address = SocketAddr::new(address.ip().to_canonical(), address.port());
            }
            network.addresses.sort_unstable();
            network.addresses.dedup();
            for cidr in &mut network.cidrs {
                *cidr = cidr.trunc();
            }
            network.cidrs.sort_unstable();
            network.cidrs.dedup();
            network.roots.sort_unstable();
            network.roots.dedup();
            NetworkAccess::new(network.addresses.clone(), network.cidrs.clone())
                .map_err(|_| Error::Invalid)?;
            let trust = TrustRoots::from_der(network.roots.clone()).map_err(|_| Error::Invalid)?;
            let fingerprints: Vec<_> = network
                .roots
                .iter()
                .map(|cert| format!("{:x}", Sha256::digest(cert)))
                .collect();
            let identity = serde_json::to_vec(&(
                network.tenant,
                &network.reference,
                &network.hostname,
                network.port,
                &network.addresses,
                &network.cidrs,
                fingerprints,
            ))?;
            let digest = format!("{:x}", Sha256::digest(identity));
            let key = (network.tenant, network.reference.clone());
            if networks
                .insert(
                    key,
                    Policy {
                        network,
                        digest,
                        trust,
                    },
                )
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self { networks })
    }

    pub(crate) fn resolve(
        &self,
        tenant: Uuid,
        reference: &str,
        endpoint: &str,
    ) -> Result<&Policy, Error> {
        let policy = self
            .networks
            .get(&(tenant, reference.to_owned()))
            .ok_or(Error::Denied)?;
        let network = &policy.network;
        let url = url::Url::parse(endpoint).map_err(|_| Error::Invalid)?;
        if url.scheme() != "https"
            || url.host_str() != Some(network.hostname.as_str())
            || url.port_or_known_default() != Some(network.port)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
        {
            return Err(Error::Denied);
        }
        // HTTPS clients can connect to a literal without invoking the hostname resolver.
        let literal = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip).to_canonical()),
            _ => None,
        };
        if literal.is_some_and(|ip| {
            !network
                .addresses
                .contains(&SocketAddr::new(ip, network.port))
        }) {
            return Err(Error::Denied);
        }
        Ok(policy)
    }
    pub(crate) async fn target(
        &self,
        c: &mut PgConnection,
        protection: &rss_mdm_native_protection::Protector,
        t: Uuid,
        subscription: &Subscription,
        now: i64,
    ) -> Result<AuthorizedTarget, webhooks::Error> {
        subscription.settings.validate()?;
        let policy = self.resolve(
            t,
            &subscription.settings.network_reference,
            &subscription.settings.endpoint,
        )?;
        let network = &policy.network;
        let material = webhooks::materials::load(
            c,
            t,
            &subscription.settings.key_reference,
            policy,
            protection,
        )
        .await?;
        let current =
            SigningKey::from_encoded(&material.current).map_err(|_| webhooks::Error::Storage)?;
        let retiring = material
            .retiring
            .as_ref()
            .map(|key| SigningKey::from_encoded(key).map_err(|_| webhooks::Error::Storage))
            .transpose()?;
        let _ = now;
        let target = webhooks::transport::Target::new(
            webhooks::transport::TargetId::parse(&subscription.id.to_string())
                .map_err(|_| webhooks::Error::Invalid)?,
            webhooks::transport::TargetVersion::new(
                subscription
                    .target_version
                    .try_into()
                    .map_err(|_| webhooks::Error::Invalid)?,
            )
            .map_err(|_| webhooks::Error::Invalid)?,
        );
        AuthorizedTarget::new(
            TenantId::parse(&t.to_string()).map_err(|_| webhooks::Error::Invalid)?,
            target,
            &subscription.settings.endpoint,
            NetworkAccess::new(network.addresses.clone(), network.cidrs.clone())
                .map_err(|_| webhooks::Error::Storage)?,
            policy.trust.clone(),
            SigningKeys::new(current, retiring),
        )
        .map_err(|_| webhooks::Error::Storage)
    }
}
