//! Admission of cold replicas based on operator-attested failure domains.
use crate::{Chunk, ColdStore};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, ErrorKind};

/// Custody terms for a placement. Neither mode offers live egress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Posture {
    /// Private backup using the operator's existing quota. Zero retainer.
    PersonalInsurance,
    /// Consumer cloud backing a paid slot, always labeled best effort.
    PaidBestEffortC3,
}

/// One paid destination and its attested provider and network identities.
pub struct Replica<'a> {
    provider: u32,
    asn: u32,
    store: &'a mut dyn ColdStore,
}

impl fmt::Debug for Replica<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replica")
            .field("provider", &self.provider)
            .field("asn", &self.asn)
            .finish_non_exhaustive()
    }
}

impl<'a> Replica<'a> {
    /// Binds a driver to its actual provider and ASN. Zero means unknown.
    pub fn new(provider: u32, asn: u32, store: &'a mut dyn ColdStore) -> Self {
        Self {
            provider,
            asn,
            store,
        }
    }
}

/// A checked set of destinations for a single archive.
pub struct Placement<'a> {
    posture: Posture,
    stores: Vec<&'a mut dyn ColdStore>,
}

impl fmt::Debug for Placement<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Placement")
            .field("posture", &self.posture)
            .field("replicas", &self.stores.len())
            .finish()
    }
}

impl<'a> Placement<'a> {
    /// Places a private copy without entering a paid quorum.
    pub fn personal(store: &'a mut dyn ColdStore) -> Self {
        Self {
            posture: Posture::PersonalInsurance,
            stores: vec![store],
        }
    }

    /// Requires at least two replicas and pairwise disjoint providers and ASNs
    /// (D10 and M4 Axis 2). Identity and prefix attestations are upstream inputs.
    ///
    /// # Errors
    /// Rejects fewer than two replicas and any unknown or repeated identity.
    pub fn paid(replicas: Vec<Replica<'a>>) -> io::Result<Self> {
        if replicas.len() < 2 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "paid placement needs at least two replicas",
            ));
        }
        let mut providers = BTreeSet::from([0]);
        let mut networks = BTreeSet::from([0]);
        let mut stores = Vec::with_capacity(replicas.len());
        for Replica {
            provider,
            asn,
            store,
        } in replicas
        {
            // Zero is reserved so unknown identities cannot count as diversity.
            if !providers.insert(provider) || !networks.insert(asn) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("unknown or repeated identity (provider {provider}, ASN {asn})"),
                ));
            }
            stores.push(store);
        }
        Ok(Self {
            posture: Posture::PaidBestEffortC3,
            stores,
        })
    }

    /// Returns the terms under which the archive will be stored.
    #[must_use]
    pub fn posture(&self) -> Posture {
        self.posture
    }

    pub(crate) fn replicate(&mut self, chunk: &mut Chunk) -> io::Result<()> {
        for store in &mut self.stores {
            store.put(chunk)?;
        }
        Ok(())
    }
}
