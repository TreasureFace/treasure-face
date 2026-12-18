//! D45 tail padding exists only inside a reconstruction stripe.
use crate::{ColdPiece, store::failure};
use std::io::{self, ErrorKind};
use tf_manifest::{CauchyMatrix, PiecePlan, parity_piece_root, reconstruct_stripe};

fn load(source: Option<ColdPiece<'_>>, real: usize, width: usize) -> io::Result<Vec<u8>> {
    match (real, source) {
        (0, None) => Ok(vec![0; width]),
        (0, Some(_)) => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "cold data in a D45 zero slot",
        )),
        (_, None) => Ok(Vec::new()),
        (_, Some(piece)) => {
            let mut data = piece.load(real)?;
            data.resize(width, 0);
            Ok(data)
        }
    }
}

fn check_parity(bytes: &[u8], width: u64, root: &[u8; 32]) -> io::Result<()> {
    if parity_piece_root(width, bytes).map_err(io::Error::other)? != *root {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("parity root mismatch for {root:02x?}"),
        ));
    }
    Ok(())
}

pub(crate) fn recover(
    matrix: &CauchyMatrix,
    length: u64,
    pieces: &[PiecePlan],
    sources: &[Option<ColdPiece<'_>>],
    roots: &[[u8; 32]],
) -> io::Result<Vec<Vec<u8>>> {
    let width = usize::try_from(length).map_err(io::Error::other)?;
    let sizes = pieces
        .iter()
        .map(|p| p.data_len)
        .chain(std::iter::repeat(0))
        .take(matrix.k())
        .chain(std::iter::repeat(length));
    let mut shards = sources
        .iter()
        .zip(sizes)
        .enumerate()
        .map(|(slot, (source, size))| {
            load(
                *source,
                usize::try_from(size).map_err(io::Error::other)?,
                width,
            )
            .map_err(|err| failure(err.kind(), format!("slot {slot}"), err))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut present: Vec<_> = shards.iter().map(|s| !s.is_empty()).collect();
    // Recompute surplus parity from the selected basis as well. Otherwise an
    // inconsistent extra parity/root pair could pass without participating.
    for (slot, flag) in present
        .iter_mut()
        .enumerate()
        .filter(|(_, p)| **p)
        .skip(matrix.k())
    {
        let stored = shards
            .get(slot)
            .ok_or_else(|| io::Error::other("missing redundant shard"))?;
        let root = roots
            .get(slot - matrix.k())
            .ok_or_else(|| io::Error::other("missing parity root"))?;
        check_parity(stored, length, root)?;
        *flag = false;
    }
    reconstruct_stripe(matrix, &mut shards, &present).map_err(io::Error::other)?;
    for (parity, root) in shards.iter().skip(matrix.k()).zip(roots) {
        check_parity(parity, length, root)?;
    }
    Ok(shards)
}

#[cfg(test)]
mod tests {
    use super::recover;
    use crate::{Archive, Backend, ColdPiece, MemoryStore, Placement};
    use tf_manifest::{CauchyMatrix, FileSpan, StripePlan, Tier, encode_stripe, parity_piece_root};

    #[test]
    fn four_of_six_recovers_two_erasures_with_a_synthetic_slot()
    -> Result<(), Box<dyn std::error::Error>> {
        let l = 262_144;
        let paths = [
            FileSpan {
                path: "a",
                length: l + 13,
            },
            FileSpan {
                path: "b",
                length: 34,
            },
        ];
        let plan = StripePlan::new(l, Tier::Mid, &paths)?;
        let matrix = CauchyMatrix::new(4, 2)?;
        let head = vec![7; 262_144];
        let mut a = vec![9; 13];
        let mut b = vec![42; 34];
        a.resize(262144, 0);
        b.resize(262144, 0);
        let zero = vec![0; 262144];
        let parity = encode_stripe(&matrix, &[&head, &a, &b, &zero])?;
        let roots = parity
            .iter()
            .map(|p| parity_piece_root(l, p))
            .collect::<Result<Vec<_>, _>>()?;
        let mut cold = head.clone();
        cold.extend(parity.iter().flatten());
        let mut store = MemoryStore::new(Backend::RcloneCrypt, 1 << 20);
        let key = [10; 32];
        let index = Archive::seal(
            Placement::personal(&mut store),
            &key,
            &mut cold.as_slice(),
            cold.len() as u64,
            1 << 20,
        )?;
        let source = |i| Some(ColdPiece::new(&index, &store, &key, i));
        let slots = [source(0), None, None, None, source(l), source(2 * l)];
        let got = recover(&matrix, l, plan.pieces(), &slots, &roots)?;
        let expected = [head, a, b, zero].into_iter().chain(parity);
        assert!(
            got.into_iter().eq(expected),
            "4-of-6 recovery differed from input"
        );
        let invalid = [None, None, None, source(0), None, None];
        assert!(recover(&matrix, l, plan.pieces(), &invalid, &roots).is_err());
        Ok(())
    }
}
