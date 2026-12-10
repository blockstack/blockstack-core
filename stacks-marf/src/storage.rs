// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::collections::{HashMap, VecDeque};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::{fmt, fs, io, mem};

use rusqlite::{Connection, OpenFlags, Transaction};
use sha2::Digest;
use stacks_common::codec::StacksMessageCodec;
use stacks_common::types::chainstate::{TrieHash, TRIEHASH_ENCODED_SIZE};
use stacks_common::util::db::{
    sql_pragma, sqlite_open, tx_begin_immediate, SQLITE_MARF_PAGE_SIZE, SQLITE_MMAP_SIZE,
};
use stacks_common::util::hash::to_hex;

use crate::bits::{
    get_node_byte_len, get_node_byte_len_compressed, is_inline_child_ptr, read_hash_bytes,
    read_nodetype, read_root_hash, reserved_root_size, resolve_inline_child_offsets,
    write_nodetype_bytes, write_nodetype_bytes_compressed,
};
use crate::blob_layout::{self, BlobHeader};
use crate::cache::*;
use crate::file::{TrieFile, TrieFileNodeHashReader};
use crate::marf::MARFOpenOpts;
use crate::node::{
    is_backptr, set_backptr, TrieCowPtr, TrieNode, TrieNodeID, TrieNodePatch, TrieNodeType, TriePtr,
};
use crate::trie::Trie;
use crate::{
    trie_sql, BlockMap, ClarityMarfTrieId, Error, MarfDataEntry, MarfTrieId, TrieHasher,
    MAX_PATCH_DEPTH,
};

/// A trait for reading the hash of a node into a given Write impl, given the pointer to a node in
/// a trie.
pub trait NodeHashReader {
    fn read_node_hash_bytes<W: Write>(&mut self, ptr: &TriePtr, w: &mut W) -> Result<(), Error>;
}

impl<T: MarfTrieId> BlockMap for TrieFileStorage<T> {
    type TrieId = T;

    fn get_block_hash(&self, id: u32) -> Result<T, Error> {
        trie_sql::get_block_hash(&self.db, id)
    }

    fn get_block_hash_caching(&mut self, id: u32) -> Result<&T, Error> {
        self.cache
            .get_block_hash_caching(id, |id| trie_sql::get_block_hash(&self.db, id))
    }

    fn is_block_hash_cached(&self, id: u32) -> bool {
        self.cache.ref_block_hash(id).is_some()
    }

    fn get_block_id(&self, block_hash: &T) -> Result<u32, Error> {
        trie_sql::get_block_identifier(&self.db, block_hash)
    }

    fn get_block_id_caching(&mut self, block_hash: &T) -> Result<u32, Error> {
        // don't use the cache if we're unconfirmed
        if self.data.unconfirmed {
            self.get_block_id(block_hash)
        } else if let Some(block_id) = self.cache.load_block_id(block_hash) {
            Ok(block_id)
        } else {
            let block_id = self.get_block_id(block_hash)?;
            self.cache.store_block_hash(block_id, block_hash.clone());
            Ok(block_id)
        }
    }
}

impl<T: MarfTrieId> BlockMap for TrieStorageConnection<'_, T> {
    type TrieId = T;

    fn get_block_hash(&self, id: u32) -> Result<T, Error> {
        trie_sql::get_block_hash(&self.db, id)
    }

    fn get_block_hash_caching<'a>(&'a mut self, id: u32) -> Result<&'a T, Error> {
        self.cache
            .get_block_hash_caching(id, |id| trie_sql::get_block_hash(&self.db, id))
    }

    fn is_block_hash_cached(&self, id: u32) -> bool {
        self.cache.ref_block_hash(id).is_some()
    }

    fn get_block_id(&self, block_hash: &T) -> Result<u32, Error> {
        trie_sql::get_block_identifier(&self.db, block_hash)
    }

    fn get_block_id_caching(&mut self, block_hash: &T) -> Result<u32, Error> {
        // don't use the cache if we're unconfirmed
        if self.data.unconfirmed {
            self.get_block_id(block_hash)
        } else if let Some(block_id) = self.cache.load_block_id(block_hash) {
            Ok(block_id)
        } else {
            let block_id = self.get_block_id(block_hash)?;
            self.cache.store_block_hash(block_id, block_hash.clone());
            Ok(block_id)
        }
    }
}

impl<T: MarfTrieId> BlockMap for TrieStorageTransaction<'_, T> {
    type TrieId = T;

    fn get_block_hash(&self, id: u32) -> Result<T, Error> {
        self.deref().get_block_hash(id)
    }

    fn get_block_hash_caching(&mut self, id: u32) -> Result<&T, Error> {
        self.deref_mut().get_block_hash_caching(id)
    }

    fn is_block_hash_cached(&self, id: u32) -> bool {
        self.deref().is_block_hash_cached(id)
    }

    fn get_block_id(&self, block_hash: &T) -> Result<u32, Error> {
        self.deref().get_block_id(block_hash)
    }

    fn get_block_id_caching(&mut self, block_hash: &T) -> Result<u32, Error> {
        self.deref_mut().get_block_id_caching(block_hash)
    }
}

impl<T: MarfTrieId> BlockMap for TrieSqlHashMapCursor<'_, T> {
    type TrieId = T;

    fn get_block_hash(&self, id: u32) -> Result<T, Error> {
        trie_sql::get_block_hash(self.db, id)
    }

    fn get_block_hash_caching(&mut self, id: u32) -> Result<&T, Error> {
        self.cache
            .get_block_hash_caching(id, |id| trie_sql::get_block_hash(self.db, id))
    }

    fn is_block_hash_cached(&self, id: u32) -> bool {
        self.cache.ref_block_hash(id).is_some()
    }

    fn get_block_id(&self, block_hash: &T) -> Result<u32, Error> {
        trie_sql::get_block_identifier(self.db, block_hash)
    }

    fn get_block_id_caching(&mut self, block_hash: &T) -> Result<u32, Error> {
        // don't use the cache if we're unconfirmed
        if self.unconfirmed {
            self.get_block_id(block_hash)
        } else if let Some(block_id) = self.cache.load_block_id(block_hash) {
            Ok(block_id)
        } else {
            let block_id = self.get_block_id(block_hash)?;
            self.cache.store_block_hash(block_id, block_hash.clone());
            Ok(block_id)
        }
    }
}

enum FlushOptions<'a, T: MarfTrieId> {
    CurrentHeader,
    NewHeader(&'a T),
    UnconfirmedTable,
}

impl<T: MarfTrieId> fmt::Display for FlushOptions<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            FlushOptions::CurrentHeader => write!(f, "self"),
            FlushOptions::NewHeader(bhh) => write!(f, "{}", bhh),
            FlushOptions::UnconfirmedTable => write!(f, "self.unconfirmed"),
        }
    }
}

/// Uncommitted storage state to be flushed
#[derive(Clone)]
pub enum UncommittedState<T: MarfTrieId> {
    /// read-write
    RW(TrieRAM<T>),
    /// read-only, sealed, with root hash
    Sealed(TrieRAM<T>, TrieHash),
}

impl<T: MarfTrieId> UncommittedState<T> {
    /// Clear the contents
    pub fn format(&mut self) -> Result<(), Error> {
        match self {
            UncommittedState::RW(ref mut trie_ram) => trie_ram.format(),
            _ => {
                panic!("FATAL: cannot format a sealed TrieRAM");
            }
        }
    }

    /// Get a hint as to how big the uncommitted state is
    pub fn size_hint(&self) -> usize {
        match self {
            UncommittedState::RW(ref trie_ram) => trie_ram.size_hint(),
            UncommittedState::Sealed(ref trie_ram, _) => trie_ram.size_hint(),
        }
    }

    /// Get an immutable reference to the inner TrieRAM
    pub fn trie_ram_ref(&self) -> &TrieRAM<T> {
        match self {
            UncommittedState::RW(ref trie_ram) => trie_ram,
            UncommittedState::Sealed(ref trie_ram, ..) => trie_ram,
        }
    }

    /// Get a mutable reference to the inner TrieRAM
    pub fn trie_ram_mut(&mut self) -> &mut TrieRAM<T> {
        match self {
            UncommittedState::RW(ref mut trie_ram) => trie_ram,
            UncommittedState::Sealed(ref mut trie_ram, ..) => trie_ram,
        }
    }

    /// Read a node's hash
    pub fn read_node_hash(&self, ptr: &TriePtr) -> Result<TrieHash, Error> {
        self.trie_ram_ref().read_node_hash(ptr)
    }

    /// Read a node's hash and the node itself
    pub fn read_nodetype(&mut self, ptr: &TriePtr) -> Result<(TrieNodeType, TrieHash), Error> {
        self.trie_ram_mut().read_nodetype(ptr)
    }

    /// Write a node and its hash to a particular slot in the TrieRAM.
    /// Panics if the UncommittedState is sealed already.
    pub fn write_nodetype(
        &mut self,
        node_array_ptr: u32,
        node: &TrieNodeType,
        hash: TrieHash,
    ) -> Result<(), Error> {
        match self {
            UncommittedState::RW(ref mut trie_ram) => {
                trie_ram.write_nodetype(node_array_ptr, node, hash)
            }
            UncommittedState::Sealed(..) => {
                panic!("FATAL: tried to write to a sealed TrieRAM");
            }
        }
    }

    /// Write a node hash to a particular slot in the TrieRAM.
    /// Panics of the UncommittedState is sealed already.
    pub fn write_node_hash(&mut self, node_array_ptr: u32, hash: TrieHash) -> Result<(), Error> {
        match self {
            UncommittedState::RW(ref mut trie_ram) => {
                trie_ram.write_node_hash(node_array_ptr, hash)
            }
            UncommittedState::Sealed(..) => {
                panic!("FATAL: tried to write to a sealed TrieRAM");
            }
        }
    }

    /// Get the last pointer (i.e. last slot) of the TrieRAM
    pub fn last_ptr(&mut self) -> Result<u32, Error> {
        self.trie_ram_mut().last_ptr()
    }

    /// Seal the TrieRAM.  Calculate its root hash and prevent any subsequent writes from
    /// succeeding.
    fn seal(
        self,
        storage_tx: &mut TrieStorageTransaction<T>,
    ) -> Result<UncommittedState<T>, Error> {
        match self {
            UncommittedState::RW(mut trie_ram) => {
                let root_hash = trie_ram.inner_seal(storage_tx)?;
                Ok(UncommittedState::Sealed(trie_ram, root_hash))
            }
            _ => {
                panic!("FATAL: tried to re-seal a sealed TrieRAM");
            }
        }
    }

    /// Dump the TrieRAM to the given writeable `f`.  If the TrieRAM is not sealed yet, then seal
    /// it first and then dump it.
    fn dump<F: Write + Seek>(
        self,
        storage_tx: &mut TrieStorageTransaction<T>,
        f: &mut F,
        bhh: &T,
    ) -> Result<(), Error> {
        if self.trie_ram_ref().block_header != *bhh {
            error!("Failed to dump {:?}: not the current block", bhh);
            return Err(Error::NotFoundError);
        }

        match self {
            UncommittedState::RW(mut trie_ram) => {
                // seal it first, then dump it
                debug!("Seal and dump trie for {}", bhh);
                trie_ram.inner_seal_dump(storage_tx)?;
                trie_ram.dump_consume(f)?;
                Ok(())
            }
            UncommittedState::Sealed(trie_ram, _rh) => {
                // already sealed
                debug!(
                    "Dump already-sealed trie for {} (root hash was {})",
                    bhh, _rh
                );
                trie_ram.dump_consume(f)?;
                Ok(())
            }
        }
    }

    /// Dump the TrieRAM to the given writeable `f`.  If the TrieRAM is not sealed yet, then seal
    /// it first and then dump it.  The nodes in the trie will be compressed before writing.
    fn dump_compressed<F: Write + Seek>(
        self,
        storage_tx: &mut TrieStorageTransaction<T>,
        f: &mut F,
        bhh: &T,
    ) -> Result<(), Error> {
        if self.trie_ram_ref().block_header != *bhh {
            error!("Failed to dump {:?}: not the current block", bhh);
            return Err(Error::NotFoundError);
        }

        match self {
            UncommittedState::RW(mut trie_ram) => {
                // seal it first, then dump it
                debug!("Seal and dump trie for {}", bhh);
                trie_ram.inner_seal_dump(storage_tx)?;
                trie_ram.dump_compressed_consume(storage_tx, f)?;
                Ok(())
            }
            UncommittedState::Sealed(trie_ram, _rh) => {
                // already sealed
                debug!(
                    "Dump already-sealed trie for {} (root hash was {})",
                    bhh, _rh
                );
                trie_ram.dump_compressed_consume(storage_tx, f)?;
                Ok(())
            }
        }
    }

    #[cfg(test)]
    pub fn print_to_stderr(&self) {
        self.trie_ram_ref().print_to_stderr()
    }
}

/// In-RAM trie storage.
/// Used by TrieFileStorage to buffer the next trie being built.
///
/// Pointers in `TrieRAM` are index-based, not disk-offset-based:
/// `TriePtr::ptr()` is treated as an in-memory node index into `data`, and
/// traversal/indexing paths are intentionally bounded to `u32`.
/// Large `u64` byte offsets are only materialized when serializing this trie
/// to persistent storage (see `dump_consume`/`dump_compressed_consume`).
#[derive(Clone)]
pub struct TrieRAM<T: MarfTrieId> {
    data: Vec<(TrieNodeType, TrieHash)>,
    block_header: T,
    readonly: bool,

    /// Number of node writes, used to estimate buffer capacity.
    write_count: u64,

    total_bytes: usize,

    /// does this TrieRAM represent data temporarily moved out of another TrieRAM?
    is_moved: bool,

    parent: T,
}

pub enum DumpPtr {
    Normal(u32),
    Patch(u32, [u8; 32], TrieNodePatch),
}

impl DumpPtr {
    pub fn ptr(&self) -> u32 {
        match self {
            Self::Normal(ptr) => *ptr,
            Self::Patch(ptr, ..) => *ptr,
        }
    }

    pub fn hash_bytes(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Normal(..) => None,
            Self::Patch(_, bytes, _) => Some(bytes),
        }
    }

    pub fn patch(&self) -> Option<&TrieNodePatch> {
        match self {
            Self::Normal(..) => None,
            Self::Patch(_, _, patch) => Some(patch),
        }
    }

    pub fn hash_and_patch(&self) -> Option<(&[u8; 32], &TrieNodePatch)> {
        match self {
            Self::Normal(..) => None,
            Self::Patch(_, hash_bytes, patch) => Some((hash_bytes, patch)),
        }
    }

    pub fn patch_mut(&mut self) -> Option<&mut TrieNodePatch> {
        match self {
            Self::Normal(..) => None,
            Self::Patch(_, _, patch) => Some(patch),
        }
    }
}

/// Trie in RAM without the serialization overhead
impl<T: MarfTrieId> TrieRAM<T> {
    pub fn new(block_header: &T, capacity_hint: usize, parent: &T) -> TrieRAM<T> {
        TrieRAM {
            data: Vec::with_capacity(capacity_hint),
            block_header: block_header.clone(),
            readonly: false,

            write_count: 0,

            total_bytes: 0,

            is_moved: false,

            parent: parent.clone(),
        }
    }

    /// Inner method to instantiate a TrieRAM from existing Trie data.
    fn from_data(block_header: T, data: Vec<(TrieNodeType, TrieHash)>, parent: T) -> TrieRAM<T> {
        TrieRAM {
            data,
            block_header,
            readonly: false,

            write_count: 0,

            total_bytes: 0,

            is_moved: false,

            parent,
        }
    }

    /// Instantiate a `TrieRAM` from this `TrieRAM`'s `data` and `block_header`.  This TrieRAM will
    /// have its data set to an empty list.  The new TrieRAM will have its `is_moved` field set to
    /// `true`.
    /// The purpose of this method is to temporarily "re-instate" a `TrieRAM` into a
    /// `TrieFileStorage` while it is being flushed, so that all of the `TrieFileStorage` methods
    /// will continue to work on it.
    ///
    /// Do not call directly; instead, use `with_reinstated_data()`.
    fn move_to(&mut self) -> TrieRAM<T> {
        let moved_data = mem::take(&mut self.data);
        TrieRAM {
            data: moved_data,
            block_header: self.block_header.clone(),
            readonly: self.readonly,

            write_count: self.write_count,

            total_bytes: self.total_bytes,

            is_moved: true,

            parent: self.parent.clone(),
        }
    }

    /// Take a given `TrieRAM` and move its `data` to this `TrieRAM`'s data.
    /// The given `TrieRAM` *must* have been created with a prior call to `self.move_to()`.
    ///
    /// Do not call directly; instead use `with_reinstated_data()`.
    fn replace_from(&mut self, other: TrieRAM<T>) {
        assert!(!self.is_moved);
        assert!(other.is_moved);
        assert_eq!(self.block_header, other.block_header);
        let _ = std::mem::replace(&mut self.data, other.data);
    }

    /// Temporarily re-instate this TrieRAM's data as the `uncommitted_writes` field in a given storage
    /// connection, run the closure `f` with it, and then restore the original `uncommitted_writes` data.
    /// This method does not compose -- calling `with_reinstated_data` within the given closure `f`
    /// will lead to a runtime panic.
    ///
    /// The purpose of this method is to calculate the trie root hash from a trie that is in the
    /// process of being flushed.
    fn with_reinstated_data<F, R>(&mut self, storage: &mut TrieStorageTransaction<T>, f: F) -> R
    where
        F: FnOnce(&mut TrieRAM<T>, &mut TrieStorageTransaction<T>) -> R,
    {
        // do NOT call this function within another instance of this function.  Only tears and
        // misery would result.
        assert!(
            !self.is_moved,
            "FATAL: tried to move a TrieRAM after it had been moved"
        );

        let old_uncommitted_writes = storage.data.uncommitted_writes.take();

        let moved_trie_ram = self.move_to();
        storage.data.uncommitted_writes = Some((
            self.block_header.clone(),
            UncommittedState::RW(moved_trie_ram),
        ));

        let result = f(self, storage);

        // restore
        let (_, moved_extended) = storage
            .data
            .uncommitted_writes
            .take()
            .expect("FATAL: unable to retake moved TrieRAM");

        match moved_extended {
            UncommittedState::RW(trie_ram) => {
                self.replace_from(trie_ram);
            }
            _ => {
                unreachable!()
            }
        };

        storage.data.uncommitted_writes = old_uncommitted_writes;
        result
    }

    /// Calculate the MARF root hash from a trie root hash.
    /// This hashes the trie root hash with a geometric series of prior trie hashes.
    fn calculate_marf_root_hash(
        &mut self,
        storage: &mut TrieStorageTransaction<T>,
        root_hash: &TrieHash,
    ) -> TrieHash {
        let (cur_block_hash, cur_block_id) = storage.get_cur_block_and_id();

        storage.data.set_block(self.block_header.clone(), None);

        let marf_root_hash = Trie::get_trie_root_hash(storage, root_hash)
            .expect("FATAL: unable to calculate MARF root hash from moved TrieRAM");

        test_debug!(
            "cur_block_hash = {}, cur_block_id = {:?}, self.block_header = {}, have last extended? {}, root_hash: {}, trie_root_hash = {}",
            &cur_block_hash,
            &cur_block_id,
            &self.block_header,
            storage.data.uncommitted_writes.is_some(),
            root_hash,
            &marf_root_hash
        );

        storage.data.set_block(cur_block_hash, cur_block_id);

        marf_root_hash
    }

    /// Calculate and store the MARF root hash, as well as any necessary intermediate nodes.  Do
    /// this only for deferred hashing mode.
    fn inner_seal_marf(
        &mut self,
        storage_tx: &mut TrieStorageTransaction<T>,
    ) -> Result<TrieHash, Error> {
        // find trie root hash
        debug!("Calculate trie root hash");
        let root_trie_hash = self.calculate_node_hashes(storage_tx, 0)?;

        // find marf root hash -- the hash of the trie root node hash, and the hashes of the
        // geometric series of ancestor tries.  Because the trie is already in the process of
        // being flushed, we have to temporarily reinstate its data into `storage_tx` so we can
        // use it to walk down the various MARF paths needed to query ancestor tries.
        let marf_root_hash = self.with_reinstated_data(storage_tx, |moved_trieram, storage| {
            debug!("Calculate marf root hash");
            moved_trieram.calculate_marf_root_hash(storage, &root_trie_hash)
        });

        if TrieHashCalculationMode::All == storage_tx.deref().hash_calculation_mode {
            // If we are doing both eager and deferred hashing (i.e. via a test), then verify
            // that we get the same marf hash either way.
            let (_, expected_root_hash) = self.get_nodetype(0)?;
            assert_eq!(expected_root_hash, &marf_root_hash);
        }

        // need to store this hash too, since we deferred calculation
        self.write_node_hash(0, marf_root_hash)?;
        Ok(marf_root_hash)
    }

    /// Get the trie root hash of the trie ram, and update all nodes' root hashes if we're in
    /// deferred hash mode.  Returns the resulting MARF root.  This is part of the seal operation.
    fn inner_seal(
        &mut self,
        storage_tx: &mut TrieStorageTransaction<T>,
    ) -> Result<TrieHash, Error> {
        if TrieHashCalculationMode::Deferred == storage_tx.deref().hash_calculation_mode
            || TrieHashCalculationMode::All == storage_tx.deref().hash_calculation_mode
        {
            self.inner_seal_marf(storage_tx)
        } else {
            // already available
            let marf_root_hash =
                self.read_node_hash(&TriePtr::new(TrieNodeID::Node256 as u8, 0, 0))?;
            Ok(marf_root_hash)
        }
    }

    #[cfg(test)]
    pub fn test_inner_seal(
        &mut self,
        storage_tx: &mut TrieStorageTransaction<T>,
    ) -> Result<TrieHash, Error> {
        self.inner_seal(storage_tx)
    }

    /// Seal a trie ram while in the process of dumping it.  If the storage's hash calculation mode
    /// is Deferred, then this updates all the node hashes as well and stores the new node hash.
    /// Otherwise, this is a no-op.
    /// This part of the seal operation.
    fn inner_seal_dump(&mut self, storage_tx: &mut TrieStorageTransaction<T>) -> Result<(), Error> {
        if TrieHashCalculationMode::Deferred == storage_tx.deref().hash_calculation_mode
            || TrieHashCalculationMode::All == storage_tx.deref().hash_calculation_mode
        {
            let marf_root_hash = self.inner_seal_marf(storage_tx)?;
            debug!("Deferred root hash calculation is {}", &marf_root_hash);
        }
        Ok(())
    }

    /// Recursively calculate all node hashes in this `TrieRAM`.  The top-most call to this method
    /// should pass `0` for `node_ptr`, since this is the pointer to the root node.  Returns the
    /// node hash for the `TrieNode` at `node_ptr`.
    /// If the given `storage_tx`'s hash calculation mode is set to
    /// `TrieHashCalculationMode::Deferred`, then this method will also store each non-leaf node's
    /// hash.
    fn calculate_node_hashes(
        &mut self,
        storage_tx: &mut TrieStorageTransaction<T>,
        node_ptr: u32, // in-memory index is always a u32
    ) -> Result<TrieHash, Error> {
        let (node, node_hash) = self.get_nodetype(node_ptr)?.to_owned();
        if node.is_leaf() {
            // base case: we already have the hash of the leaf, so return it.
            Ok(node_hash)
        } else {
            // inductive case: calculate children hashes, hash them, and return that hash.
            let mut hasher = TrieHasher::new();
            let empty_node_hash = TrieHash::EMPTY;

            node.write_consensus_bytes(storage_tx, &mut hasher)
                .expect("IO Failure pushing to hasher.");

            // calculate the hashes of this node's children, and store them if they're in the
            // same trie.
            for ptr in node.ptrs().iter() {
                if ptr.is_empty() {
                    // hash of empty string
                    hasher.write_all(empty_node_hash.as_bytes())?;
                } else if !is_backptr(ptr.id()) {
                    let child_idx = ptr.try_ptr_into_u32()?;
                    // hash is the hash of this node's children
                    let node_hash = self.calculate_node_hashes(storage_tx, child_idx)?;

                    trace!(
                        "calculate_node_hashes({:?}): at chr {} ptr {}: {:?} {:?}",
                        &self.block_header,
                        ptr.chr(),
                        ptr.ptr(),
                        &node_hash,
                        node
                    );
                    hasher.write_all(node_hash.as_bytes())?;

                    if TrieHashCalculationMode::Deferred == storage_tx.deref().hash_calculation_mode
                        && ptr.id() != TrieNodeID::Leaf as u8
                    {
                        // need to store this hash too, since we deferred calculation
                        self.write_node_hash(child_idx, node_hash)?;
                    }
                } else {
                    // hash is that of the block that contains this node
                    let block_hash = storage_tx.get_block_hash_caching(ptr.back_block())?;
                    trace!(
                        "calculate_node_hashes({:?}): at chr {} bkptr {}: {:?} {:?}",
                        &self.block_header,
                        ptr.chr(),
                        ptr.ptr(),
                        &block_hash,
                        node
                    );
                    hasher.write_all(block_hash.as_bytes())?;
                }
            }

            let node_hash = {
                let mut buf = [0u8; 32];
                buf.copy_from_slice(hasher.finalize().as_slice());
                TrieHash(buf)
            };

            Ok(node_hash)
        }
    }

    /// Walk through the buffered TrieNodes and dump them to f.
    /// This consumes this TrieRAM instance.
    ///
    /// Uses a child-before-parent DFS write order.
    ///
    /// The root node's space is reserved at the front of the
    /// blob (immediately after the header) assuming u64 pointers,
    /// and it is written last once all child offsets are known.
    pub(crate) fn dump_consume<F: Write + Seek>(mut self, f: &mut F) -> Result<u64, Error> {
        let header_size = blob_layout::ROOT_NODE_OFFSET as u64;
        let root_mem_ptr = TriePtr::new(TrieNodeID::Node256 as u8, 0, 0).try_ptr_into_u32()?;

        // Step 1: collect nodes in root-first DFS order.
        let write_order = {
            let mut order = Vec::with_capacity(self.data.len());
            let mut stack = vec![root_mem_ptr];
            while let Some(ptr) = stack.pop() {
                order.push(ptr);
                let (node, _) = self.get_nodetype(ptr)?;
                if !node.is_leaf() {
                    for child in node.ptrs().iter() {
                        if is_inline_child_ptr(child) {
                            stack.push(child.try_ptr_into_u32()?);
                        }
                    }
                }
            }
            order
        };
        // Split root from the remaining nodes.
        let (&root_ptr, descendants) = write_order
            .split_first()
            .ok_or_else(|| Error::CorruptionError("Empty trie in dump_consume".into()))?;
        if root_ptr != root_mem_ptr {
            return Err(Error::CorruptionError(
                "Root node missing from dump_consume write order".into(),
            ));
        }

        // Step 2: reserve space for the root at the front of the blob.
        //
        // We assume all inline child pointers need u64 encoding (worst case).
        // When some child offsets fit in u32, the root's actual size is
        // smaller than the reserved space, leaving a small dead gap (at most
        // 4 * n_inline_children bytes) between the root and the first descendant.
        let root_reserved_size = {
            let (root_node, _) = self.get_nodetype(root_mem_ptr)?;
            reserved_root_size(get_node_byte_len(root_node), root_node.ptrs())?
        };

        // Write the fixed blob header.
        f.rewind()?;
        f.write_all(self.parent.as_bytes())
            .map_err(Error::IOError)?;
        f.seek(SeekFrom::Start(blob_layout::RESERVED_FIELD_OFFSET as u64))?;
        f.write_all(&0u32.to_le_bytes()).map_err(Error::IOError)?;

        f.seek(SeekFrom::Start(header_size + root_reserved_size))?;

        // Map from in-memory index -> file offset where each node was written.
        let mut file_offsets = vec![0u64; self.data.len()];

        // Step 3: write all descendant nodes in child-before-parent order.
        //
        // Reverse-iterating `descendants` ensures each child's file offset is already
        // recorded by the time we write its parent.
        for &mem_ptr in descendants.iter().rev() {
            let mem_idx = mem_ptr as usize;
            *file_offsets.get_mut(mem_idx).ok_or_else(|| {
                Error::CorruptionError("Node index out of range in dump_consume".into())
            })? = f.stream_position()?;

            let entry = self.data.get_mut(mem_idx).ok_or_else(|| {
                Error::CorruptionError("Invalid node pointer in dump_consume".into())
            })?;

            if !entry.0.is_leaf() {
                resolve_inline_child_offsets(entry.0.ptrs_mut(), &file_offsets)?;
            }

            write_nodetype_bytes(f, &entry.0, &entry.1)?;
        }

        let end_offset = f.stream_position()?;

        // Step 4: write the root node into its reserved space.
        let entry = self
            .data
            .get_mut(root_mem_ptr as usize)
            .ok_or_else(|| Error::CorruptionError("Invalid root pointer in dump_consume".into()))?;

        if !entry.0.is_leaf() {
            resolve_inline_child_offsets(entry.0.ptrs_mut(), &file_offsets)?;
        }
        f.seek(SeekFrom::Start(header_size))?;
        let root_written = write_nodetype_bytes(f, &entry.0, &entry.1)?;
        debug_assert!(
            root_written <= root_reserved_size,
            "root wrote {root_written} bytes but only {root_reserved_size} were reserved"
        );

        Ok(end_offset)
    }

    fn make_node_patch(
        storage_tx: &mut TrieStorageTransaction<T>,
        base_ptr: TrieCowPtr,
        node: &TrieNodeType,
    ) -> Result<Option<TrieNodePatch>, Error> {
        let cur_block = storage_tx.get_cur_block();
        let old_node_res: Result<TrieNodeType, Error> = (|| {
            storage_tx.open_block(&base_ptr.block_id())?;
            let node = storage_tx.read_nodetype_nohash(base_ptr.ptr())?;
            Ok(node)
        })();

        if old_node_res.is_err() {
            // restore
            storage_tx.open_block(&cur_block)?;
        }

        match old_node_res {
            Ok(old_node) => {
                if old_node.path_bytes() != node.path_bytes() {
                    return Ok(None);
                }

                trace!(
                    "Make patch from old node from block {:?} to new node {:?}",
                    &old_node,
                    node
                );
                Ok(TrieNodePatch::try_from_nodetype(
                    *base_ptr.ptr(),
                    &old_node,
                    node,
                ))
            }
            Err(Error::Patch(_, old_patch)) => {
                // building atop an existing patch.
                // Make sure that the base node's path isn't different from this node
                match storage_tx.inner_read_patched_persisted_nodetype(
                    base_ptr.ptr().back_block(),
                    *base_ptr.ptr(),
                    false,
                ) {
                    Ok((base_node, _)) => {
                        if base_node.path_bytes() != node.path_bytes() {
                            return Ok(None);
                        }
                        trace!(
                            "Make patch from old patch {:?} to new node {:?}",
                            &old_patch,
                            node
                        );
                        Ok(TrieNodePatch::try_from_patch(
                            *base_ptr.ptr(),
                            &old_patch,
                            node,
                        ))
                    }
                    Err(e) => {
                        storage_tx.open_block(&cur_block)?;
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Walk through the buffered TrieNodes and dump them to f, compressing the trie.
    /// This consumes this TrieRAM instance.
    /// The trie will already have been sealed.
    ///
    /// Space improvements:
    /// * Do not store backptr 0's if the node isn't a backptr
    /// * Store a compact representation for sparse child pointer lists
    /// * If a node was copied from another, then only store the difference in ptrs (TrieNodePatch)
    ///
    /// Uses a child-before-parent DFS write order.
    ///
    /// Returns Ok(len) to report number of bytes written
    /// Returns Err(..) if we fail to write
    pub(crate) fn dump_compressed_consume<F: Write + Seek>(
        mut self,
        storage_tx: &mut TrieStorageTransaction<T>,
        f: &mut F,
    ) -> Result<u64, Error> {
        let header_size = blob_layout::ROOT_NODE_OFFSET as u64;
        let max_patch_depth = MAX_PATCH_DEPTH as usize;
        let root_mem_ptr = TriePtr::new(TrieNodeID::Node256 as u8, 0, 0).try_ptr_into_u32()?;

        // Step 1: collect nodes in root-first DFS order, computing patch
        // payloads along the way.
        let mut write_order = Vec::with_capacity(self.data.len());
        {
            let mut stack = vec![root_mem_ptr];
            while let Some(pointer) = stack.pop() {
                let (node, node_hash) = self.get_nodetype(pointer)?;

                // If possible, store a patch instead of the whole node.
                let mut patch_node_opt = if !node.is_leaf()
                    && node.get_patches().len() < max_patch_depth
                {
                    if let Some((last_patch_block_id, last_patch_ptr, _)) =
                        node.get_patches().last()
                    {
                        let block_hash = storage_tx.get_block_hash_caching(*last_patch_block_id)?;
                        let mut patch_ptr = TriePtr::new(
                            set_backptr(TrieNodeID::Patch as u8),
                            last_patch_ptr.chr(),
                            last_patch_ptr.ptr(),
                        );
                        patch_ptr.back_block = *last_patch_block_id;
                        let base_ptr = TrieCowPtr::new(block_hash.clone(), patch_ptr);
                        let patch_node_opt = Self::make_node_patch(storage_tx, base_ptr, node)?;
                        if let Some(patch_node) = patch_node_opt {
                            trace!("Create amendment patch for node at {base_ptr:?}: {node:?}");
                            Some((node_hash.to_bytes(), patch_node))
                        } else {
                            None
                        }
                    } else if let Some(cowptr) = node.get_cow_ptr() {
                        let patch_node_opt = Self::make_node_patch(storage_tx, *cowptr, node)?;
                        if let Some(patch_node) = patch_node_opt {
                            trace!("Create COW patch for node at {cowptr:?}: {node:?}");
                            Some((node_hash.to_bytes(), patch_node))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                debug_assert!({
                    if let Some((_, patch_node)) = patch_node_opt.as_ref() {
                        let node_inline = node
                            .ptrs()
                            .iter()
                            .filter(|p| is_inline_child_ptr(p))
                            .map(|p| p.chr());
                        let diff_inline = patch_node
                            .ptr_diff
                            .iter()
                            .filter(|p| is_inline_child_ptr(p))
                            .map(|p| p.chr());
                        node_inline.eq(diff_inline)
                    } else {
                        true
                    }
                });

                // Push children onto the DFS stack.
                if !node.is_leaf() {
                    for child in node.ptrs().iter() {
                        if is_inline_child_ptr(child) {
                            let idx = child.try_ptr_into_u32()?;
                            stack.push(idx);
                        }
                    }
                }

                if let Some((hash_bytes, patch)) = patch_node_opt.take() {
                    write_order.push(DumpPtr::Patch(pointer, hash_bytes, patch));
                } else {
                    write_order.push(DumpPtr::Normal(pointer));
                }
            }
        }
        // Split root (index 0) from the remaining nodes.
        let (root_dp, descendants) = write_order.split_first_mut().ok_or_else(|| {
            Error::CorruptionError("Empty trie in dump_compressed_consume".into())
        })?;
        if root_dp.ptr() != root_mem_ptr {
            return Err(Error::CorruptionError(
                "Root node missing from dump_compressed_consume write order".into(),
            ));
        }

        // Step 2: reserve space for the root at the front of the blob.
        //
        // We assume all inline child pointers need u64 encoding (worst case).
        // When some child offsets fit in u32, the root's actual size is
        // smaller than the reserved space, leaving a small dead gap (at most
        // 4 * n_inline_children bytes) between the root and the first descendant.
        let root_reserved_size = {
            if let Some(patch) = root_dp.patch() {
                reserved_root_size(TRIEHASH_ENCODED_SIZE + patch.size(), &patch.ptr_diff)?
            } else {
                let (root_node, _) = self.get_nodetype(root_mem_ptr)?;
                reserved_root_size(get_node_byte_len_compressed(root_node), root_node.ptrs())?
            }
        };

        // Write the fixed blob header.
        f.rewind()?;
        f.write_all(self.parent.as_bytes())
            .map_err(Error::IOError)?;
        f.seek(SeekFrom::Start(blob_layout::RESERVED_FIELD_OFFSET as u64))?;
        f.write_all(&0u32.to_le_bytes()).map_err(Error::IOError)?;

        // Seek past the reserved root space.
        f.seek(SeekFrom::Start(header_size + root_reserved_size))?;

        // Map from in-memory index -> file offset where each node was written.
        let mut file_offsets = vec![0u64; self.data.len()];

        // Helper: write a DumpPtr (patch or normal) to the file.
        fn write_dump_ptr<F: Write + Seek>(
            f: &mut F,
            dp: &DumpPtr,
            data: &[(TrieNodeType, TrieHash)],
        ) -> Result<(), Error> {
            if let Some((hash_bytes, patch)) = dp.hash_and_patch() {
                f.write_all(hash_bytes)?;
                patch.consensus_serialize(f).map_err(|e| {
                    Error::CorruptionError(format!("Failed to serialize patch: {e:?}"))
                })?;
            } else {
                let node = data.get(dp.ptr() as usize).ok_or_else(|| {
                    Error::CorruptionError("node pointer invalid in compressed dump".into())
                })?;
                write_nodetype_bytes_compressed(f, &node.0, node.1)?;
            }
            Ok(())
        }

        // Step 3: write all descendant nodes in child-before-parent order.
        //
        // Reverse-iterating `descendants` ensures each child's file offset is already
        // recorded by the time we write its parent.
        for dp in descendants.iter_mut().rev() {
            let dp_idx = dp.ptr() as usize;
            *file_offsets.get_mut(dp_idx).ok_or_else(|| {
                Error::CorruptionError("Node index out of range in dump_compressed_consume".into())
            })? = f.stream_position()?;
            if let Some(patch) = dp.patch_mut() {
                resolve_inline_child_offsets(patch.ptr_diff.as_mut_slice(), &file_offsets)?;
            } else {
                let entry = self.data.get_mut(dp_idx).ok_or_else(|| {
                    Error::CorruptionError("Invalid node pointer in dump_compressed_consume".into())
                })?;
                if !entry.0.is_leaf() {
                    resolve_inline_child_offsets(entry.0.ptrs_mut(), &file_offsets)?;
                }
            }
            write_dump_ptr(f, dp, &self.data)?;
        }

        let end_offset = f.stream_position()?;

        // Step 4: write the root node into its reserved space.
        if let Some(patch) = root_dp.patch_mut() {
            resolve_inline_child_offsets(patch.ptr_diff.as_mut_slice(), &file_offsets)?;
        } else {
            let entry = self.data.get_mut(root_dp.ptr() as usize).ok_or_else(|| {
                Error::CorruptionError("Invalid root pointer in dump_compressed_consume".into())
            })?;
            if !entry.0.is_leaf() {
                resolve_inline_child_offsets(entry.0.ptrs_mut(), &file_offsets)?;
            }
        }
        f.seek(SeekFrom::Start(header_size))?;
        write_dump_ptr(f, root_dp, &self.data)?;
        debug_assert!(
            f.stream_position().unwrap_or(u64::MAX) - header_size <= root_reserved_size,
            "root exceeded its reserved space"
        );

        Ok(end_offset)
    }

    /// load the trie from F.
    /// The trie will have the same structure as the on-disk trie, but it may have nodes in a
    /// different order.
    pub fn load<F: Read + Seek>(f: &mut F, bhh: &T) -> Result<TrieRAM<T>, Error> {
        let mut data: Vec<(TrieNodeType, TrieHash)> = vec![];
        let mut frontier = VecDeque::new();

        // read parent
        f.rewind()?;
        let parent_hash_bytes = read_hash_bytes(f)?;
        let parent_hash = T::from_bytes(parent_hash_bytes);

        let root_disk_ptr = blob_layout::ROOT_NODE_OFFSET as u64;

        let root_ptr = TriePtr::new(TrieNodeID::Node256 as u8, 0, root_disk_ptr);
        let (mut root_node, root_hash) = read_nodetype(f, &root_ptr)
            .inspect_err(|e| error!("Failed to read root node info for {bhh:?}: {e:?}"))?;

        let mut next_index = 1;

        if let TrieNodeType::Node256(ref mut data) = root_node {
            // queue children in the same order we stored them
            for ptr in data.ptrs.iter_mut() {
                if is_inline_child_ptr(ptr) {
                    frontier.push_back(*ptr);

                    // fix up ptrs
                    ptr.ptr = next_index;
                    next_index += 1;
                }
            }
        } else {
            return Err(Error::CorruptionError(
                "First TrieRAM node is not a Node256".to_string(),
            ));
        }

        data.push((root_node, root_hash));

        while !frontier.is_empty() {
            let next_ptr = frontier
                .pop_front()
                .expect("BUG: no ptr in non-empty frontier");
            let (mut next_node, next_hash) = read_nodetype(f, &next_ptr)
                .inspect_err(|e| error!("Failed to read node at {next_ptr:?}: {e:?}"))?;

            if !next_node.is_leaf() {
                // queue children in the same order we stored them
                let ptrs: &mut [TriePtr] = match next_node {
                    TrieNodeType::Node4(ref mut data) => &mut data.ptrs,
                    TrieNodeType::Node16(ref mut data) => &mut data.ptrs,
                    TrieNodeType::Node48(ref mut data) => &mut data.ptrs,
                    TrieNodeType::Node256(ref mut data) => &mut data.ptrs,
                    _ => {
                        unreachable!();
                    }
                };

                for ptr in ptrs {
                    if is_inline_child_ptr(ptr) {
                        frontier.push_back(*ptr);

                        // fix up ptrs
                        ptr.ptr = next_index;
                        next_index += 1;
                    }
                }
            }

            data.push((next_node, next_hash));
        }

        Ok(TrieRAM::from_data((*bhh).clone(), data, parent_hash))
    }

    /// Hint as to how many entries to allocate for the inner Vec when creating a TrieRAM
    fn size_hint(&self) -> usize {
        self.write_count as usize
        // the size hint is used for a capacity guess on the data vec, which is _nodes_
        //  NOT bytes. this led to enormous over-allocations
    }

    /// Clear the TrieRAM contents
    pub fn format(&mut self) -> Result<(), Error> {
        if self.readonly {
            trace!("Read-only!");
            return Err(Error::ReadOnlyError);
        }

        self.data.clear();
        Ok(())
    }

    /// Read a node's hash from the TrieRAM.  ptr.ptr() is an array index.
    pub fn read_node_hash(&self, ptr: &TriePtr) -> Result<TrieHash, Error> {
        let idx = ptr.try_ptr_into_usize()?;
        let (_, node_trie_hash) = self.data.get(idx).ok_or_else(|| {
            error!(
                "TrieRAM: Failed to read node bytes: {} >= {}",
                ptr.ptr(),
                self.data.len()
            );
            Error::NotFoundError
        })?;

        Ok(*node_trie_hash)
    }

    /// Get an immutable reference to a node and its hash from the TrieRAM.  ptr.ptr() is an array index.
    pub fn get_nodetype(&self, ptr: u32) -> Result<&(TrieNodeType, TrieHash), Error> {
        self.data.get(ptr as usize).ok_or_else(|| {
            error!(
                "TrieRAM get_nodetype({:?}): Failed to read node: {} >= {}",
                &self.block_header,
                ptr,
                self.data.len()
            );
            Error::NotFoundError
        })
    }

    /// Get an owned instance of a node and its hash from the TrieRAM.  ptr.ptr() is an array
    /// index.
    /// Note that this will never return a patch node, since we only ever store patch nodes to
    /// persistent media.
    pub fn read_nodetype(&mut self, ptr: &TriePtr) -> Result<(TrieNodeType, TrieHash), Error> {
        trace!(
            "TrieRAM: read_nodetype({:?}): at {:?}",
            &self.block_header,
            ptr
        );

        let idx = ptr.try_ptr_into_usize()?;
        if let Some(node) = self.data.get(idx) {
            Ok(node.clone())
        } else {
            error!(
                "TrieRAM read_nodetype({:?}): Failed to read node {:?}: {} >= {}",
                &self.block_header,
                ptr,
                ptr.ptr(),
                self.data.len()
            );
            Err(Error::NotFoundError)
        }
    }

    /// Store a node and its hash to the TrieRAM at the given slot.
    pub fn write_nodetype(
        &mut self,
        node_array_ptr: u32,
        node: &TrieNodeType,
        hash: TrieHash,
    ) -> Result<(), Error> {
        if self.readonly {
            trace!("Read-only!");
            return Err(Error::ReadOnlyError);
        }

        trace!(
            "TrieRAM: write_nodetype({:?}): at {}: {:?} {:?}",
            &self.block_header,
            node_array_ptr,
            &hash,
            node
        );

        self.write_count += 1;
        let node_index = node_array_ptr as usize;
        if let Some(existing_node) = self.data.get_mut(node_index) {
            *existing_node = (node.clone(), hash);
            Ok(())
        } else if node_array_ptr
            == u32::try_from(self.data.len()).map_err(|_| Error::OverflowError)?
        {
            self.data.push((node.clone(), hash));
            self.total_bytes += get_node_byte_len(node);
            Ok(())
        } else {
            error!("Failed to write node bytes: off the end of the buffer");
            Err(Error::NotFoundError)
        }
    }

    /// Store a node hash into the TrieRAM at a given node slot.
    pub fn write_node_hash(&mut self, node_array_ptr: u32, hash: TrieHash) -> Result<(), Error> {
        if self.readonly {
            trace!("Read-only!");
            return Err(Error::ReadOnlyError);
        }

        trace!(
            "TrieRAM: write_node_hash({:?}): at {}: {:?}",
            &self.block_header,
            node_array_ptr,
            &hash,
        );

        // can only set the hash of an existing node
        let node_index = node_array_ptr as usize;
        if let Some(existing_node) = self.data.get_mut(node_index) {
            existing_node.1 = hash;
            Ok(())
        } else {
            error!("Failed to write node hash bytes: off the end of the buffer");
            Err(Error::NotFoundError)
        }
    }

    /// Get the next ptr value for a node to store.
    pub fn last_ptr(&mut self) -> Result<u32, Error> {
        u32::try_from(self.data.len()).map_err(|_| Error::OverflowError)
    }

    #[cfg(test)]
    pub fn print_to_stderr(&self) {
        for dat in self.data.iter() {
            eprintln!("{}: {:?}", &dat.1, &dat.0);
        }
    }

    #[cfg(test)]
    pub fn data(&self) -> &Vec<(TrieNodeType, TrieHash)> {
        &self.data
    }
}

impl<T: MarfTrieId> NodeHashReader for TrieRAM<T> {
    fn read_node_hash_bytes<W: Write>(&mut self, ptr: &TriePtr, w: &mut W) -> Result<(), Error> {
        let idx = ptr.try_ptr_into_usize()?;
        let (_, node_trie_hash) = self.data.get(idx).ok_or_else(|| {
            error!(
                "TrieRAM: Failed to read node bytes: {} >= {}",
                ptr.ptr(),
                self.data.len()
            );
            Error::NotFoundError
        })?;
        w.write_all(node_trie_hash.as_bytes())?;
        Ok(())
    }
}

pub struct TrieSqlCursor<'a> {
    db: &'a Connection,
    block_id: u32,
}

pub struct TrieSqlHashMapCursor<'a, T: MarfTrieId> {
    db: &'a Connection,
    cache: &'a mut BlockHashCache<T>,
    unconfirmed: bool,
}

impl NodeHashReader for TrieSqlCursor<'_> {
    fn read_node_hash_bytes<W: Write>(&mut self, ptr: &TriePtr, w: &mut W) -> Result<(), Error> {
        trie_sql::read_node_hash_bytes(self.db, w, self.block_id, ptr)
    }
}

enum SqliteConnection<'a> {
    ConnRef(&'a Connection),
    Tx(Transaction<'a>),
}

impl Deref for SqliteConnection<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            SqliteConnection::ConnRef(x) => x,
            SqliteConnection::Tx(tx) => tx,
        }
    }
}

impl<'a, T: MarfTrieId> Deref for TrieStorageTransaction<'a, T> {
    type Target = TrieStorageConnection<'a, T>;
    fn deref(&self) -> &TrieStorageConnection<'a, T> {
        &self.connection
    }
}

impl<'a, T: MarfTrieId> DerefMut for TrieStorageTransaction<'a, T> {
    fn deref_mut(&mut self) -> &mut TrieStorageConnection<'a, T> {
        &mut self.connection
    }
}

///
/// TrieStorageTransaction is a pointer to an open TrieFileStorage with an
///   open SQLite transaction. Any storage methods which require a transaction
///   are defined _only_ for this struct (e.g., the flush methods).
///
pub struct TrieStorageTransaction<'a, T: MarfTrieId> {
    /// Storage view backed by this transaction.
    connection: TrieStorageConnection<'a, T>,
    /// Serialized extension whose lock may be restored by savepoint rollback in this transaction.
    serialized_lock: Option<T>,
}

/// Hash calculation mode
#[derive(Debug, Clone, PartialEq, Copy)]
pub enum TrieHashCalculationMode {
    /// Calculate all trie node hashes as we insert leaves
    Immediate,
    /// Do not calculate trie node hashes until we dump the trie to disk
    Deferred,
    /// Calculate trie hashes both on leaf insert and on trie dump.  Used for testing.
    All,
}

///
///  TrieStorageConnection is a pointer to an open TrieFileStorage,
///    with either a SQLite &Connection (non-mut, so it cannot start a TX)
///    or a Transaction. Mutations on TrieStorageConnection's `data` field
///    propagate to the TrieFileStorage that created the connection.
///  This is the main interface to the storage methods, and defines most
///    of the storage functionality.
///
pub struct TrieStorageConnection<'a, T: MarfTrieId> {
    pub db_path: &'a str,
    db: SqliteConnection<'a>,
    blobs: Option<&'a mut TrieFile>,
    data: &'a mut TrieStorageTransientData<T>,
    cache: &'a mut BlockHashCache<T>,
    pub hash_calculation_mode: TrieHashCalculationMode,
    compress: bool,

    /// row ID of a trie that represents unconfirmed state (i.e. trie state that will never become
    /// part of the MARF, but nevertheless represents a persistent scratch space).  If this field
    /// is Some(..), then the storage connection here was used to (re-)open an unconfirmed trie
    /// (via `open_unconfirmed()` or `open_block()` when `self.unconfirmed()` is `true`), or used
    /// to create an unconfirmed trie (via `extend_to_unconfirmed_block()`).
    unconfirmed_block_id: Option<u32>,

    // used in testing in order to short-circuit block-height lookups
    //   when the trie struct is tested outside of marf.rs usage
    #[cfg(test)]
    pub test_genesis_block: &'a mut Option<T>,
}

///
///  TrieStorageTransientData holds all the data that _isn't_ committed
///   to the underlying SQL storage. Used internally to simplify
///   the TrieStorageConnection/TrieFileStorage interactions
///
pub struct TrieStorageTransientData<T: MarfTrieId> {
    /// This is all the nodes written but not yet committed to disk.
    pub uncommitted_writes: Option<(T, UncommittedState<T>)>,

    /// Currently-open block (may be `uncommitted_writes.unwrap().0`)
    cur_block: T,
    /// Tracking the row_id for the cur_block. If cur_block == uncommitted_writes,
    ///   this value should always be None
    cur_block_id: Option<u32>,

    /// Runtime statistics on reading nodes
    read_count: u64,
    read_backptr_count: u64,
    read_node_count: u64,
    read_leaf_count: u64,

    /// Runtime statistics on writing nodes
    write_count: u64,
    write_node_count: u64,
    write_leaf_count: u64,

    /// List of ancestral trie root hashes that must be hashed with the `uncommitted_writes` root node
    /// hash to produce the MarfTrieId for the trie when it gets written to disk.  This is
    /// maintained by the MARF whenever it needs to update the trie root hash after a leaf insert,
    /// so that a batch of leaf inserts into `uncommitted_writes` don't require an ancestor trie hash
    /// query more than once.
    trie_ancestor_hash_bytes_cache: Option<(T, Vec<TrieHash>)>,

    /// Is the trie opened read-only?
    readonly: bool,

    /// Does this trie represent unconfirmed state?
    unconfirmed: bool,

    /// Snapshot metadata if this MARF is squashed.
    squash_info: Option<SquashInfo>,
}

/// Snapshot metadata cached at open time for squashed MARFs.
#[derive(Clone, Debug)]
pub struct SquashInfo {
    /// Archival MARF root hash committed to the chain at the squash boundary.
    pub archival_marf_root_hash: TrieHash,
    /// Root node hash of the squash trie. i.e. `hash(consensus_bytes(root) || children_content_hashes)`
    pub squash_root_node_hash: TrieHash,
    /// Backing MARF's own height at the squash tip - Stacks block height for
    /// the clarity/index MARFs, sortition block height for the sortition MARF.
    pub squash_height: u32,
}

// disk-backed Trie.
// Keeps the last-extended Trie in-RAM and flushes it to disk on either a call to flush() or a call
// to extend_to_block() with a different block header hash.
pub struct TrieFileStorage<T: MarfTrieId> {
    pub db_path: String,

    db: Connection,
    blobs: Option<TrieFile>,
    data: TrieStorageTransientData<T>,
    cache: BlockHashCache<T>,
    hash_calculation_mode: TrieHashCalculationMode,
    compress: bool,

    // used in testing in order to short-circuit block-height lookups
    //   when the trie struct is tested outside of marf.rs usage
    #[cfg(test)]
    pub test_genesis_block: Option<T>,
}

/// A writer that requires an exact byte count and rejects writes exceeding the remaining length.
///
/// Write and flush failures remain observable at completion even if the callback ignores them.
struct ExactLengthWriter<'a> {
    /// Backend destination owned by the current transaction.
    writer: &'a mut dyn Write,
    /// Bytes still required to complete the extent.
    remaining: u64,
    /// Whether a write or flush failed.
    failed: bool,
}

impl ExactLengthWriter<'_> {
    /// Succeed only if the exact byte count was written without any write or flush failures.
    fn finish(self) -> Result<(), Error> {
        if self.failed {
            return Err(io::Error::other("serialized trie copy failed").into());
        }

        // Reject a short copy even if the callback reported success.
        if self.remaining != 0 {
            return Err(
                io::Error::new(io::ErrorKind::UnexpectedEof, "short serialized trie copy").into(),
            );
        }

        Ok(())
    }
}

impl Write for ExactLengthWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Reject writes that would exceed the remaining length.
        if bytes.len() as u64 > self.remaining {
            self.failed = true;

            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "serialized trie exceeds its extent",
            ));
        }

        // Attempt to write the bytes to the underlying writer.
        match self.writer.write(bytes) {
            Ok(written) => {
                self.remaining = self.remaining.checked_sub(written as u64).ok_or_else(|| {
                    self.failed = true;
                    io::Error::other("destination reported a write beyond the serialized extent")
                })?;

                Ok(written)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush().inspect_err(|_| self.failed = true)
    }
}

/// Helper to open a MARF
fn marf_sqlite_open<P: AsRef<Path>>(
    db_path: P,
    open_flags: OpenFlags,
    foreign_keys: bool,
) -> Result<Connection, Error> {
    let db = sqlite_open(db_path, open_flags, foreign_keys)?;
    sql_pragma(&db, "mmap_size", &SQLITE_MMAP_SIZE)?;
    if !open_flags.contains(OpenFlags::SQLITE_OPEN_READ_ONLY) {
        sql_pragma(&db, "page_size", &SQLITE_MARF_PAGE_SIZE)?;
    }
    Ok(db)
}

impl<T: MarfTrieId> TrieStorageTransientData<T> {
    /// Target the transient data to a particular block, and optionally its block ID
    fn set_block(&mut self, bhh: T, id: Option<u32>) {
        trace!("set_block({},{:?})", &bhh, &id);
        self.cur_block_id = id;
        self.cur_block = bhh;
    }

    fn clear_block_id(&mut self) {
        self.cur_block_id = None;
    }

    fn set_squash_info(&mut self, squash_info: Option<SquashInfo>) {
        self.squash_info = squash_info;
    }
}

pub struct ReopenedTrieStorageConnection<'a, T: MarfTrieId> {
    pub db_path: &'a str,
    db: &'a Connection,
    blobs: Option<TrieFile>,
    data: TrieStorageTransientData<T>,
    cache: BlockHashCache<T>,
    pub hash_calculation_mode: TrieHashCalculationMode,
    compress: bool,

    // used in testing in order to short-circuit block-height lookups
    //   when the trie struct is tested outside of marf.rs usage
    #[cfg(test)]
    pub test_genesis_block: Option<T>,
}

impl<'a, T: MarfTrieId> ReopenedTrieStorageConnection<'a, T> {
    pub fn db_conn(&self) -> &Connection {
        self.db
    }

    pub fn connection(&mut self) -> TrieStorageConnection<'_, T> {
        TrieStorageConnection {
            db: SqliteConnection::ConnRef(self.db),
            db_path: self.db_path,
            data: &mut self.data,
            blobs: self.blobs.as_mut(),
            cache: &mut self.cache,
            hash_calculation_mode: self.hash_calculation_mode,
            unconfirmed_block_id: None,
            compress: self.compress,

            #[cfg(test)]
            test_genesis_block: &mut self.test_genesis_block,
        }
    }
}

impl<T: MarfTrieId> TrieFileStorage<T> {
    /// Detect whether this MARF was produced by a squash operation and, if
    /// so, cache the squash metadata [`SquashInfo`].
    ///
    /// The metadata is read from the `marf_squash_info` SQL table.
    fn load_squash_info(&mut self) -> Result<(), Error> {
        let squash_info = trie_sql::read_squash_info(&self.db)?.map(|sql_info| SquashInfo {
            archival_marf_root_hash: sql_info.archival_marf_root_hash,
            squash_root_node_hash: sql_info.squash_root_node_hash,
            squash_height: sql_info.squash_height,
        });

        self.data.set_squash_info(squash_info);
        Ok(())
    }

    /// Returns cached squashing metadata, if present.
    pub fn squash_info(&self) -> Option<&SquashInfo> {
        self.data.squash_info.as_ref()
    }

    pub fn connection(&mut self) -> TrieStorageConnection<'_, T> {
        TrieStorageConnection {
            db: SqliteConnection::ConnRef(&self.db),
            db_path: &self.db_path,
            data: &mut self.data,
            blobs: self.blobs.as_mut(),
            cache: &mut self.cache,
            hash_calculation_mode: self.hash_calculation_mode,
            unconfirmed_block_id: None,
            compress: self.compress,

            #[cfg(test)]
            test_genesis_block: &mut self.test_genesis_block,
        }
    }

    /// Build a read-only storage connection which can be used for reads without modifying the
    ///  calling TrieFileStorage struct (i.e., the tip pointer is only changed in the connection)
    ///  but reusing the TrieFileStorage's existing SQLite Connection (avoiding the overhead of
    ///   `reopen_readonly`).
    pub fn reopen_connection(&self) -> Result<ReopenedTrieStorageConnection<'_, T>, Error> {
        let data = TrieStorageTransientData {
            uncommitted_writes: self.data.uncommitted_writes.clone(),
            cur_block: self.data.cur_block.clone(),
            cur_block_id: self.data.cur_block_id,

            read_count: 0,
            read_backptr_count: 0,
            read_node_count: 0,
            read_leaf_count: 0,

            write_count: 0,
            write_node_count: 0,
            write_leaf_count: 0,

            trie_ancestor_hash_bytes_cache: None,

            readonly: true,
            unconfirmed: self.unconfirmed(),

            squash_info: self.data.squash_info.clone(),
        };
        // perf note: should we attempt to clone the cache
        let cache = BlockHashCache::new();
        let blobs = if self.blobs.is_some() {
            Some(TrieFile::from_db_path(&self.db_path, true)?)
        } else {
            None
        };
        let hash_calculation_mode = self.hash_calculation_mode;
        Ok(ReopenedTrieStorageConnection {
            db_path: &self.db_path,
            db: &self.db,
            blobs,
            data,
            cache,
            hash_calculation_mode,
            compress: self.compress,
            #[cfg(test)]
            test_genesis_block: self.test_genesis_block.clone(),
        })
    }

    pub fn transaction(&mut self) -> Result<TrieStorageTransaction<'_, T>, Error> {
        if self.readonly() {
            return Err(Error::ReadOnlyError);
        }
        let tx = tx_begin_immediate(&mut self.db)?;

        Ok(TrieStorageTransaction {
            serialized_lock: None,
            connection: TrieStorageConnection {
                db: SqliteConnection::Tx(tx),
                db_path: &self.db_path,
                data: &mut self.data,
                blobs: self.blobs.as_mut(),
                cache: &mut self.cache,
                hash_calculation_mode: self.hash_calculation_mode,
                compress: self.compress,
                unconfirmed_block_id: None,

                #[cfg(test)]
                test_genesis_block: &mut self.test_genesis_block,
            },
        })
    }

    pub fn sqlite_conn(&self) -> &Connection {
        &self.db
    }

    /// Begin a raw SQLite transaction against the MARF's backing database.
    ///
    /// Reports `rusqlite::Error` rather than [`Error`] so that callers keep full
    /// fidelity over how a transaction failure is classified in their own error
    /// type; MARF-internal callers convert with `?` as usual.
    pub fn sqlite_tx(&mut self) -> Result<Transaction<'_>, rusqlite::Error> {
        if self.readonly() {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("MARF storage opened read-only".to_string()),
            ));
        }
        tx_begin_immediate(&mut self.db)
    }

    pub fn into_sqlite_conn(self) -> Connection {
        self.db
    }

    fn open_opts(
        db_path: &str,
        readonly: bool,
        unconfirmed: bool,
        marf_opts: MARFOpenOpts,
    ) -> Result<TrieFileStorage<T>, Error> {
        let mut create_flag = false;
        let open_flags = if db_path != ":memory:" {
            match fs::metadata(db_path) {
                Err(e) => {
                    if e.kind() == io::ErrorKind::NotFound {
                        // need to create
                        if !readonly {
                            create_flag = true;
                            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
                        } else {
                            return Err(Error::NotFoundError);
                        }
                    } else {
                        return Err(Error::IOError(e));
                    }
                }
                Ok(_md) => {
                    // can just open
                    if !readonly {
                        OpenFlags::SQLITE_OPEN_READ_WRITE
                    } else {
                        OpenFlags::SQLITE_OPEN_READ_ONLY
                    }
                }
            }
        } else {
            create_flag = true;
            if !readonly {
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_CREATE
            }
        };

        let mut db = marf_sqlite_open(db_path, open_flags, false)?;
        let db_path = db_path.to_string();

        if create_flag {
            trie_sql::create_tables_if_needed(&mut db)?;
        }

        let mut blobs = if marf_opts.external_blobs {
            Some(TrieFile::from_db_path(&db_path, readonly)?)
        } else {
            None
        };

        if readonly {
            trie_sql::ensure_no_migration_necessary::<T>(&mut db)?;
            if trie_sql::detect_partial_migration(&db)? {
                return Err(Error::CorruptionError(
                    "PARTIAL MIGRATION DETECTED! This is an irrecoverable error. You will need to restart your node from genesis."
                        .to_string(),
                ));
            }
        } else {
            let prev_schema_version = trie_sql::migrate_tables_if_needed::<T>(&mut db)?;
            // Only the schema-2 migration moved trie blobs to external storage.
            // Later schema migrations should not rewrite the blob.
            if prev_schema_version < trie_sql::SQL_MARF_EXTERNAL_BLOBS_SCHEMA_VERSION
                || marf_opts.force_db_migrate
            {
                if let Some(blobs) = blobs.as_mut() {
                    if TrieFile::exists(&db_path)? {
                        // migrate blobs out of the old DB
                        blobs.export_trie_blobs::<T>(&db, &db_path)?;
                    }
                }
            }
            if trie_sql::detect_partial_migration(&db)? {
                panic!(
                    "PARTIAL MIGRATION DETECTED! This is an irrecoverable error. You will need to restart your node from genesis."
                );
            }
        }

        debug!(
            "Opened TrieFileStorage {}; external blobs: {}",
            db_path,
            blobs.is_some()
        );

        let cache = BlockHashCache::new();

        let mut ret = TrieFileStorage {
            db_path,
            db,
            cache,
            blobs,
            hash_calculation_mode: marf_opts.hash_calculation_mode,
            compress: marf_opts.compress,

            data: TrieStorageTransientData {
                uncommitted_writes: None,
                cur_block: T::sentinel(),
                cur_block_id: None,

                read_count: 0,
                read_backptr_count: 0,
                read_node_count: 0,
                read_leaf_count: 0,

                write_count: 0,
                write_node_count: 0,
                write_leaf_count: 0,

                trie_ancestor_hash_bytes_cache: None,

                readonly,
                unconfirmed,

                squash_info: None,
            },

            // used in testing in order to short-circuit block-height lookups
            //   when the trie struct is tested outside of marf.rs usage
            #[cfg(test)]
            test_genesis_block: None,
        };

        ret.load_squash_info()?;
        Ok(ret)
    }

    #[cfg(test)]
    pub fn new_memory(marf_opts: MARFOpenOpts) -> Result<TrieFileStorage<T>, Error> {
        TrieFileStorage::open(":memory:", marf_opts)
    }

    pub fn open(db_path: &str, marf_opts: MARFOpenOpts) -> Result<TrieFileStorage<T>, Error> {
        TrieFileStorage::open_opts(db_path, false, false, marf_opts)
    }

    pub fn open_readonly(
        db_path: &str,
        marf_opts: MARFOpenOpts,
    ) -> Result<TrieFileStorage<T>, Error> {
        TrieFileStorage::open_opts(db_path, true, false, marf_opts)
    }

    pub fn open_unconfirmed(
        db_path: &str,
        marf_opts: MARFOpenOpts,
    ) -> Result<TrieFileStorage<T>, Error> {
        TrieFileStorage::open_opts(db_path, false, true, marf_opts)
    }

    pub fn open_unconfirmed_readonly(
        db_path: &str,
        marf_opts: MARFOpenOpts,
    ) -> Result<TrieFileStorage<T>, Error> {
        TrieFileStorage::open_opts(db_path, true, true, marf_opts)
    }

    pub fn readonly(&self) -> bool {
        self.data.readonly
    }

    /// Return true if this storage connection was opened with the intention of operating on an
    /// unconfirmed trie -- i.e. this is a storage connection for reading and writing a persisted
    /// scratch space trie, such as one for storing unconfirmed microblock transactions in the
    /// chain state.
    pub fn unconfirmed(&self) -> bool {
        self.data.unconfirmed
    }

    /// Returns a new TrieFileStorage in read-only mode.
    ///
    /// Returns Err if the underlying SQLite database connection cannot be created.
    pub fn reopen_readonly(&self) -> Result<TrieFileStorage<T>, Error> {
        let db = marf_sqlite_open(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY, false)?;
        let cache = BlockHashCache::new();
        let blobs = if self.blobs.is_some() {
            Some(TrieFile::from_db_path(&self.db_path, true)?)
        } else {
            None
        };

        trace!("Make read-only view of TrieFileStorage: {}", &self.db_path);

        // TODO: borrow self.uncommitted_writes; don't copy them
        let mut ret = TrieFileStorage {
            db_path: self.db_path.clone(),
            db,
            blobs,
            cache,
            hash_calculation_mode: self.hash_calculation_mode,
            compress: self.compress,

            data: TrieStorageTransientData {
                uncommitted_writes: self.data.uncommitted_writes.clone(),
                cur_block: self.data.cur_block.clone(),
                cur_block_id: self.data.cur_block_id,

                read_count: 0,
                read_backptr_count: 0,
                read_node_count: 0,
                read_leaf_count: 0,

                write_count: 0,
                write_node_count: 0,
                write_leaf_count: 0,

                trie_ancestor_hash_bytes_cache: None,

                readonly: true,
                unconfirmed: self.unconfirmed(),

                squash_info: self.data.squash_info.clone(),
            },

            // used in testing in order to short-circuit block-height lookups
            //   when the trie struct is tested outside of marf.rs usage
            #[cfg(test)]
            test_genesis_block: self.test_genesis_block.clone(),
        };

        ret.load_squash_info()?;
        Ok(ret)
    }
}

impl<'a, T: MarfTrieId> TrieStorageTransaction<'a, T> {
    /// reopen this transaction as a read-only marf.
    ///  _does not_ preserve the cur_block/open tip
    pub fn reopen_readonly(&self) -> Result<TrieFileStorage<T>, Error> {
        let db = marf_sqlite_open(self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY, false)?;
        let blobs = if self.blobs.is_some() {
            Some(TrieFile::from_db_path(self.db_path, true)?)
        } else {
            None
        };

        trace!(
            "Make read-only view of TrieStorageTransaction: {}",
            &self.db_path
        );

        let cache = BlockHashCache::new();

        // TODO: borrow self.uncommitted_writes; don't copy them
        let mut ret = TrieFileStorage {
            db_path: self.db_path.to_string(),
            db,
            blobs,
            cache,
            hash_calculation_mode: self.hash_calculation_mode,
            compress: self.compress,

            data: TrieStorageTransientData {
                uncommitted_writes: None,
                cur_block: T::sentinel(),
                cur_block_id: None,

                read_count: 0,
                read_backptr_count: 0,
                read_node_count: 0,
                read_leaf_count: 0,

                write_count: 0,
                write_node_count: 0,
                write_leaf_count: 0,

                trie_ancestor_hash_bytes_cache: None,

                readonly: true,
                unconfirmed: self.unconfirmed(),

                squash_info: self.data.squash_info.clone(),
            },

            // used in testing in order to short-circuit block-height lookups
            //   when the trie struct is tested outside of marf.rs usage
            #[cfg(test)]
            test_genesis_block: self.test_genesis_block.clone(),
        };

        ret.load_squash_info()?;
        Ok(ret)
    }

    /// Run `cls` with a mutable reference to the inner trie blobs opt.
    pub(crate) fn with_trie_blobs<F, R>(&mut self, cls: F) -> R
    where
        F: FnOnce(&Connection, &mut Option<&mut TrieFile>) -> R,
    {
        let mut blobs = self.blobs.take();
        let res = cls(&self.db, &mut blobs);
        self.blobs = blobs;
        res
    }

    /// Inner method for flushing the UncommittedState's TrieRAM to disk.
    fn inner_flush(&mut self, flush_options: FlushOptions<'_, T>) -> Result<(), Error> {
        // save the currently-buffered Trie to disk, and atomically put it into place (possibly to
        // a different block than the one opened, as indicated by final_bhh).
        // Runs once -- subsequent calls are no-ops.
        // Panics on a failure to rename the Trie file into place (i.e. if the actual commitment
        // fails).
        self.clear_cached_ancestor_hashes_bytes();
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }
        if let Some((bhh, trie_ram)) = self.data.uncommitted_writes.take() {
            trace!("Buffering block flush started.");

            // Enable MARF compression only when:
            // - Compression is explicitly requested, and
            // - The flush option is *not* `FlushOptions::UnconfirmedTable`, which is used when
            //   writing an unconfirmed trie for Stacks 2.x.
            //
            //   Compression is intentionally disabled for unconfirmed tries to avoid regressions
            //   in `TrieRAM::load`, which is responsible for loading these unconfirmed structures.
            let marf_compression_enabled =
                self.compress && !matches!(flush_options, FlushOptions::UnconfirmedTable);

            let buffer = self.serialize_trie(bhh.clone(), trie_ram, marf_compression_enabled)?;

            trace!("Buffering block flush finished.");
            debug!("Flush: {} to {}", &bhh, flush_options);

            let block_id = match flush_options {
                FlushOptions::CurrentHeader => {
                    if self.unconfirmed() {
                        return Err(Error::UnconfirmedError);
                    }
                    self.with_trie_blobs(|db, blobs| match blobs {
                        Some(blobs) => blobs.store_trie_blob(db, &bhh, &buffer),
                        None => {
                            test_debug!("Stored trie blob {bhh} to db");
                            trie_sql::write_trie_blob(db, &bhh, &buffer)
                        }
                    })?
                }
                FlushOptions::NewHeader(real_bhh) => {
                    // If we opened a block with a given hash, but want to store it as a block with a *different*
                    // hash, then call this method to update the internal storage state to make it so.  This is
                    // necessary for validating blocks in the blockchain, since the miner will always build a
                    // block whose hash is all 0's (since it can't know the final block hash).  As such, a peer
                    // will process a block as if it's hash is all 0's (in order to validate the state root), and
                    // then use this method to switch over the block hash to the "real" block hash.
                    if self.data.unconfirmed {
                        return Err(Error::UnconfirmedError);
                    }

                    let new_block_id = self.with_trie_blobs(|db, blobs| match blobs {
                        Some(blobs) => blobs.store_trie_blob(db, real_bhh, &buffer),
                        None => {
                            test_debug!("Stored trie blob {} to db", real_bhh);
                            trie_sql::write_trie_blob(db, real_bhh, &buffer)
                        }
                    })?;
                    self.data.set_block(real_bhh.clone(), Some(new_block_id));
                    new_block_id
                }
                FlushOptions::UnconfirmedTable => {
                    if !self.unconfirmed() {
                        return Err(Error::UnconfirmedError);
                    }
                    trie_sql::write_trie_blob_to_unconfirmed(&self.db, &bhh, &buffer)?
                }
            };

            trie_sql::drop_lock(&self.db, &bhh)?;

            debug!("Flush: identifier of {} is {}", flush_options, block_id);
        }

        Ok(())
    }

    /// Flush uncommitted state to disk.
    pub fn flush(&mut self) -> Result<(), Error> {
        if self.data.unconfirmed {
            self.inner_flush(FlushOptions::UnconfirmedTable)
        } else {
            self.inner_flush(FlushOptions::CurrentHeader)
        }
    }

    /// Flush uncommitted state to disk, but under the given block hash.
    pub fn flush_to(&mut self, bhh: &T) -> Result<(), Error> {
        self.inner_flush(FlushOptions::NewHeader(bhh))
    }

    /// Return sealed trie bytes in the same format as an ordinary flush.
    fn serialize_trie(
        &mut self,
        bhh: T,
        trie: UncommittedState<T>,
        compress: bool,
    ) -> Result<Vec<u8>, Error> {
        let mut cursor = Cursor::new(Vec::new());
        if compress {
            trie.dump_compressed(self, &mut cursor, &bhh)?;
        } else {
            trie.dump(self, &mut cursor, &bhh)?;
        }
        Ok(cursor.into_inner())
    }

    /// Return sealed bytes and discard the current extension without registering a block.
    ///
    /// See [`crate::MarfTransaction::serialize_and_discard`] for format, transaction and
    /// error semantics.
    pub fn serialize_and_discard(&mut self) -> Result<Vec<u8>, Error> {
        if self.readonly() {
            return Err(Error::ReadOnlyError);
        }
        if self.unconfirmed() {
            return Err(Error::UnconfirmedError);
        }

        // Remove the extension from pending writes so it cannot be flushed by a later commit.
        let (bhh, trie) = self
            .data
            .uncommitted_writes
            .take()
            .ok_or(Error::NotOpenedError)?;

        // Serialize the trie to obtain its sealed bytes.
        let result = self.serialize_trie(bhh.clone(), trie, self.compress);
        self.clear_cached_ancestor_hashes_bytes();

        // Retain the lock identity for savepoint recovery and reset the read cursor,
        // even if serialization failed.
        self.serialized_lock = Some(bhh.clone());
        self.data.set_block(T::sentinel(), None);

        let bytes = result?;

        // Release the lock now; savepoint rollback may restore it.
        trie_sql::drop_lock(&self.db, &bhh)?;

        Ok(bytes)
    }

    /// Promote a serialized trie without committing or caching a provisional block ID.
    ///
    /// Target existence is not checked. Failures after the header-length check, including a
    /// duplicate target, require rollback.
    ///
    /// See [`crate::MarfTransaction::promote_from`] for serialized-input requirements and
    /// restrictions on reading before commit.
    pub fn promote_from(
        &mut self,
        target: &T,
        len: u64,
        copy: impl FnOnce(&Connection, &mut dyn Write) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.readonly() {
            return Err(Error::ReadOnlyError);
        }
        if self.unconfirmed() {
            return Err(Error::UnconfirmedError);
        }
        if len < blob_layout::READER_PREFIX_LEN as u64 {
            return Err(Error::CorruptionError(
                "serialized trie is shorter than its header".into(),
            ));
        }

        // Discard the current extension so commit cannot flush it alongside the promoted trie.
        self.discard_provisional_trie()?;

        // Promote by storing the serialized bytes and registering them under the target block hash.
        // Both storage backends must receive exactly `len` bytes.
        self.with_trie_blobs(|db, blobs| {
            let copy_exact = |db: &Connection, writer: &mut dyn Write| {
                let mut writer = ExactLengthWriter {
                    writer,
                    remaining: len,
                    failed: false,
                };
                copy(db, &mut writer)?;
                writer.finish()
            };

            match blobs {
                Some(blobs) => blobs.store_trie_blob_with(db, target, len, copy_exact),
                None => trie_sql::write_trie_blob_with(db, target, len, copy_exact),
            }
        })?;

        Ok(())
    }

    /// Drop the uncommitted state and any associated cached state.
    pub fn drop_extending_trie(&mut self) {
        if let Some(bhh) = self.clear_extending_trie() {
            trie_sql::drop_lock(&self.db, &bhh)
                .expect("Corruption: Failed to drop the extended trie lock");
        }
    }

    /// Discard the current extension and release its lock without committing.
    ///
    /// Locks restored by savepoint rollback are released even if serialization already
    /// consumed the in-memory trie. Lock-release failure leaves no trie to flush;
    /// the caller must roll back the transaction.
    pub fn discard_provisional_trie(&mut self) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }

        // Serialization may have consumed the extension before savepoint rollback restored its lock.
        let bhh = self
            .clear_extending_trie()
            .or_else(|| self.serialized_lock.clone());

        // Reset the read cursor before lock cleanup, even if releasing the lock fails.
        self.data.set_block(T::sentinel(), None);

        if let Some(bhh) = bhh {
            trie_sql::drop_lock(&self.db, &bhh)?;
        }

        Ok(())
    }

    /// Remove transient trie state, returning the discarded extension's block hash.
    fn clear_extending_trie(&mut self) -> Option<T> {
        if self.data.readonly {
            return None;
        }

        // Discard the buffered extension and invalidate its cached state.
        self.clear_cached_ancestor_hashes_bytes();
        let trie = self.data.uncommitted_writes.take();
        self.data.clear_block_id();

        trie.map(|(bhh, _)| bhh)
    }

    /// Drop the unconfirmed state and uncommitted state.
    pub fn drop_unconfirmed_trie(&mut self, bhh: &T) {
        if self.readonly() || !self.unconfirmed() {
            return;
        }

        self.clear_cached_ancestor_hashes_bytes();

        trie_sql::drop_unconfirmed_trie(&self.db, bhh)
            .expect("Corruption: Failed to drop unconfirmed trie");
        trie_sql::drop_lock(&self.db, bhh)
            .expect("Corruption: Failed to drop the extended trie lock");

        self.data.uncommitted_writes = None;
        self.data.clear_block_id();
    }

    /// Seal the inner uncommitted TrieRAM and return the MARF root hash.
    /// Only works if there's an uncommitted TrieRAM extension; panics if not.
    pub fn seal(&mut self) -> Result<TrieHash, Error> {
        if let Some((bhh, trie_ram)) = self.data.uncommitted_writes.take() {
            let sealed_trie_ram = trie_ram.seal(self)?;
            let root_hash = match &sealed_trie_ram {
                UncommittedState::Sealed(_, root_hash) => *root_hash,
                _ => {
                    unreachable!("FATAL: .seal() did not make a sealed trieram");
                }
            };
            self.data.uncommitted_writes = Some((bhh, sealed_trie_ram));
            Ok(root_hash)
        } else {
            panic!("FATAL: tried to a .seal() a trie that was not extended");
        }
    }

    /// Extend the forest of Tries to include a new confirmed block.
    /// Fails if the block already exists, or if the storage is read-only, or open
    /// only for unconfirmed state.
    pub fn extend_to_block(&mut self, bhh: &T) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }
        if self.data.unconfirmed {
            return Err(Error::UnconfirmedError);
        }
        if self.get_block_id_caching(bhh).is_ok() {
            warn!("Block already exists: {}", &bhh);
            return Err(Error::ExistsError);
        }

        self.clear_cached_ancestor_hashes_bytes();

        self.flush()?;

        let size_hint = match self.data.uncommitted_writes {
            Some((_, ref trie_storage)) => 2 * trie_storage.size_hint(),
            None => 1024, // don't try to guess _byte_ allocation here.
        };

        let trie_buf = TrieRAM::new(bhh, size_hint, &self.data.cur_block);

        // place a lock on this block, so we can't extend to it again
        if !trie_sql::lock_bhh_for_extension(self.sqlite_tx(), bhh, false)? {
            warn!("Block already extended: {}", &bhh);
            return Err(Error::ExistsError);
        }

        self.switch_trie(bhh, UncommittedState::RW(trie_buf));
        Ok(())
    }

    /// Extend the forest of Tries to include a new unconfirmed block.
    /// If the unconfirmed block (bhh) already exists, then load up its trie as the uncommitted_writes
    /// trie.
    pub fn extend_to_unconfirmed_block(&mut self, bhh: &T) -> Result<bool, Error> {
        if !self.data.unconfirmed {
            return Err(Error::UnconfirmedError);
        }

        self.clear_cached_ancestor_hashes_bytes();

        self.flush()?;

        // try to load up the trie
        let (trie_buf, created, unconfirmed_block_id) =
            if let Some(block_id) = trie_sql::get_unconfirmed_block_identifier(&self.db, bhh)? {
                debug!("Reload unconfirmed trie {} ({})", bhh, block_id);

                // restore trie
                let mut fd = trie_sql::open_trie_blob(&self.db, block_id)?;

                test_debug!("Unconfirmed trie block ID for {} is {}", bhh, block_id);
                (TrieRAM::load(&mut fd, bhh)?, false, Some(block_id))
            } else {
                debug!("Instantiate unconfirmed trie {}", bhh);

                // new trie
                let size_hint = match self.data.uncommitted_writes {
                    Some((_, ref trie_storage)) => 2 * trie_storage.size_hint(),
                    None => 1024, // don't try to guess _byte_ allocation here.
                };

                (
                    TrieRAM::new(bhh, size_hint, &self.data.cur_block),
                    true,
                    None,
                )
            };

        // place a lock on this block, so we can't extend to it again
        if !trie_sql::tx_lock_bhh_for_extension(&self.db, bhh, true)? {
            warn!("Block already extended: {}", &bhh);
            return Err(Error::ExistsError);
        }

        self.unconfirmed_block_id = unconfirmed_block_id;
        self.switch_trie(bhh, UncommittedState::RW(trie_buf));
        Ok(created)
    }

    /// Clear out the underlying storage.
    pub fn format(&mut self) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }

        debug!("Format TrieFileStorage");

        // blow away db
        trie_sql::clear_tables(self.sqlite_tx())?;

        if let Some((_, ref mut trie_storage)) = self.data.uncommitted_writes {
            trie_storage.format()?
        };

        self.data.set_block(T::sentinel(), None);

        self.data.uncommitted_writes = None;
        self.clear_cached_ancestor_hashes_bytes();

        Ok(())
    }

    pub fn sqlite_tx(&self) -> &Transaction<'a> {
        match &self.connection.db {
            SqliteConnection::Tx(ref tx) => tx,
            SqliteConnection::ConnRef(_) => {
                unreachable!(
                    "BUG: Constructed TrieStorageTransaction with a bare sqlite connection ref."
                );
            }
        }
    }

    pub fn sqlite_tx_mut(&mut self) -> &mut Transaction<'a> {
        match &mut self.connection.db {
            SqliteConnection::Tx(ref mut tx) => tx,
            SqliteConnection::ConnRef(_) => {
                unreachable!(
                    "BUG: Constructed TrieStorageTransaction with a bare sqlite connection ref."
                );
            }
        }
    }

    pub fn commit_tx(self) {
        match self.connection.db {
            SqliteConnection::Tx(tx) => {
                tx.commit().expect("CORRUPTION: Failed to commit MARF");
            }
            SqliteConnection::ConnRef(_) => {
                unreachable!(
                    "BUG: Constructed TrieStorageTransaction with a bare sqlite connection ref."
                );
            }
        }
    }

    /// Discard transient trie state and roll back SQL changes without issuing cleanup queries.
    /// Locks acquired in this transaction are released by rollback.
    pub fn rollback_trie(mut self) {
        self.clear_extending_trie();
        self.data.set_block(T::sentinel(), None);
        self.rollback();
    }

    pub fn rollback(self) {
        match self.connection.db {
            SqliteConnection::Tx(tx) => {
                tx.rollback().expect("CORRUPTION: Failed to commit MARF");
            }
            SqliteConnection::ConnRef(_) => {
                unreachable!(
                    "BUG: Constructed TrieStorageTransaction with a bare sqlite connection ref."
                );
            }
        }
    }
}

impl<T: MarfTrieId> TrieStorageConnection<'_, T> {
    pub fn readonly(&self) -> bool {
        self.data.readonly
    }

    pub fn unconfirmed(&self) -> bool {
        self.data.unconfirmed
    }

    /// Returns true when this storage represents a squashed MARF.
    pub fn is_squashed(&self) -> bool {
        self.data.squash_info.is_some()
    }

    /// Returns cached squashing metadata, if present.
    pub fn squash_info(&self) -> Option<&SquashInfo> {
        self.data.squash_info.as_ref()
    }

    /// MARF height at the squash boundary, if this storage is squashed.
    pub fn squash_height(&self) -> Option<u32> {
        self.squash_info().map(|info| info.squash_height)
    }

    /// Set cached squashing metadata for this storage connection.
    pub(crate) fn set_squash_info(&mut self, squash_info: Option<SquashInfo>) {
        self.data.set_squash_info(squash_info);
    }

    /// Returns a reference to the underlying SQLite connection.
    pub(crate) fn sqlite_conn(&self) -> &Connection {
        &self.db
    }

    /// Warm the file-backed blob offset cache from rows already loaded by the caller.
    ///
    /// No-op for SQLite-internal storage.
    pub(super) fn warm_trie_offsets_from_entries(&mut self, block_entries: &[MarfDataEntry<T>]) {
        if let Some(trie_file) = self.blobs.as_deref_mut() {
            for entry in block_entries {
                trie_file.cache_trie_offset(entry.block_id, entry.external_offset);
            }
        }
    }

    /// Forwards to [`TrieFile::prefetch_node`].
    /// No-op for SQLite-internal storage.
    pub(super) fn prefetch_node(&self, block_id: u32, in_block_ptr: u64, node_id: u8) {
        let u64_ptr_offsets = self.squash_info().is_some();
        if let Some(trie_file) = self.blobs.as_deref() {
            trie_file.prefetch_node(block_id, in_block_ptr, node_id, u64_ptr_offsets);
        }
    }

    /// Bulk-read the [`BlobHeader`] of many blocks. Entries should be
    /// sorted by `external_offset` ascending so each parallel reader
    /// works a contiguous file region. Only disk-backed `TrieFile`s use the
    /// parallel path; RAM-backed `TrieFile`s and SQLite-internal storage
    /// fall back to per-block reads.
    pub(super) fn bulk_read_blob_headers_sorted(
        &mut self,
        sorted_entries: &[MarfDataEntry<T>],
    ) -> Result<HashMap<T, BlobHeader<T>>, Error>
    where
        T: Send + Sync,
    {
        if let Some(trie_file @ TrieFile::Disk(_)) = self.blobs.as_deref() {
            return trie_file.bulk_read_blob_headers_sorted(sorted_entries);
        }
        // No flat file to stream from (RAM-backed or SQLite-internal blobs):
        // fall back to per-row reads.
        let mut headers = HashMap::with_capacity(sorted_entries.len());
        for entry in sorted_entries {
            let header = self.read_blob_header(entry.block_id)?;
            headers.insert(entry.block_hash.clone(), header);
        }
        Ok(headers)
    }

    /// Read a block's [`BlobHeader`].
    pub(super) fn read_blob_header(&mut self, block_id: u32) -> Result<BlobHeader<T>, Error> {
        let db: &Connection = &self.db;
        match self.blobs.as_deref_mut() {
            Some(trie_file) => trie_file.read_blob_header::<T>(db, block_id),
            None => {
                let mut blob = trie_sql::open_trie_blob(db, block_id)?;
                let mut buf = [0u8; blob_layout::READER_PREFIX_LEN];
                blob.read_exact(&mut buf)?;
                Ok(BlobHeader::parse(&buf))
            }
        }
    }

    /// Read this block's height from the squashed-block side table.
    ///
    /// Returns `None` for archival MARFs and for blocks outside the squashed
    /// range.
    pub fn squashed_block_height(&self, block_hash: &T) -> Result<Option<u32>, Error> {
        if !self.is_squashed() {
            return Ok(None);
        }

        trie_sql::read_squashed_block_height_by_hash(self.sqlite_conn(), block_hash)
    }

    /// Read this block's archival MARF root hash from the squashed-block side
    /// table.
    ///
    /// Returns `None` for archival MARFs and for blocks outside the squashed
    /// range.
    pub fn squashed_block_root_hash(&self, block_hash: &T) -> Result<Option<TrieHash>, Error> {
        if !self.is_squashed() {
            return Ok(None);
        }

        trie_sql::read_squashed_block_root_hash_by_hash(self.sqlite_conn(), block_hash)
    }

    /// Reject trie traversal below the squash height, where blocks share the
    /// squash blob.
    pub fn check_historical_read_allowed(&self, block_hash: &T) -> Result<(), Error> {
        let Some(squash_height) = self.squash_height() else {
            return Ok(());
        };

        // A block being extended in RAM is always above the squash height, so it is never in
        // `marf_squashed_blocks`. Skip the per-read SQL probe for it.
        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if block_hash == uncommitted_bhh {
                return Ok(());
            }
        }

        let Some(block_height) = self.squashed_block_height(block_hash)? else {
            return Ok(());
        };

        if block_height < squash_height {
            return Err(Error::HistoricalReadInSquashedRange {
                block_height,
                squash_height,
            });
        }

        Ok(())
    }

    pub fn set_cached_ancestor_hashes_bytes(&mut self, bhh: &T, bytes: Vec<TrieHash>) {
        self.data.trie_ancestor_hash_bytes_cache = Some((bhh.clone(), bytes));
    }

    pub fn clear_cached_ancestor_hashes_bytes(&mut self) {
        self.data.trie_ancestor_hash_bytes_cache = None;
    }

    pub fn get_root_hash_at(&mut self, tip: &T) -> Result<TrieHash, Error> {
        // Squashed historical blocks keep their archival roots in SQL.
        if let Some(root_hash) = self.squashed_block_root_hash(tip)? {
            return Ok(root_hash);
        }

        let cur_block_hash = self.get_cur_block();

        self.open_block(tip)?;
        let root_hash_res = read_root_hash(self);

        // restore
        self.open_block(&cur_block_hash)?;
        root_hash_res
    }

    pub fn check_cached_ancestor_hashes_bytes(&mut self, bhh: &T) -> Option<Vec<TrieHash>> {
        if let Some((ref cached_bhh, ref cached_bytes)) = self.data.trie_ancestor_hash_bytes_cache {
            if cached_bhh == bhh {
                return Some(cached_bytes.clone());
            }
        }
        None
    }

    #[cfg(test)]
    pub fn stats(&mut self) -> (u64, u64) {
        let r = self.data.read_count;
        let w = self.data.write_count;
        self.data.read_count = 0;
        self.data.write_count = 0;
        (r, w)
    }

    #[cfg(test)]
    pub fn node_stats(&mut self) -> (u64, u64, u64) {
        let nr = self.data.read_node_count;
        let br = self.data.read_backptr_count;
        let nw = self.data.write_node_count;

        self.data.read_node_count = 0;
        self.data.read_backptr_count = 0;
        self.data.write_node_count = 0;

        (nr, br, nw)
    }

    #[cfg(test)]
    pub fn leaf_stats(&mut self) -> (u64, u64) {
        let lr = self.data.read_leaf_count;
        let lw = self.data.write_leaf_count;

        self.data.read_leaf_count = 0;
        self.data.write_leaf_count = 0;

        (lr, lw)
    }

    /// Recover from partially-written state -- i.e. blow it away.
    /// Doesn't get called automatically.
    pub fn recover(db_path: &String) -> Result<(), Error> {
        let conn = marf_sqlite_open(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE, false)?;
        trie_sql::clear_lock_data(&conn)
    }

    /// Read the Trie root node's hash from the block table.
    #[cfg(any(test, feature = "testing"))]
    pub fn read_block_root_hash(&mut self, bhh: &T) -> Result<TrieHash, Error> {
        let root_hash_ptr = TriePtr::new(
            TrieNodeID::Node256 as u8,
            0,
            TrieStorageConnection::<T>::root_ptr_disk(),
        );
        if let Some(blobs) = self.blobs.as_mut() {
            // stored in a blobs file
            blobs.get_node_hash_bytes_by_bhh(&self.db, bhh, &root_hash_ptr)
        } else {
            // stored to DB
            trie_sql::get_node_hash_bytes_by_bhh(&self.db, bhh, &root_hash_ptr)
        }
    }

    #[cfg(test)]
    fn inner_read_persisted_root_to_blocks(&mut self) -> Result<HashMap<TrieHash, T>, Error> {
        let ret = match self.blobs.as_mut() {
            Some(blobs) => HashMap::from_iter(blobs.read_all_block_hashes_and_roots(&self.db)?),
            None => HashMap::from_iter(trie_sql::read_all_block_hashes_and_roots(&self.db)?),
        };
        Ok(ret)
    }

    /// Generate a mapping between Trie root hashes and the blocks that contain them.
    ///
    /// For squashed MARFs, blocks within the squashed range (0..=H) share a
    /// single shared trie storage whose stored trie hash was computed at height H.
    /// The standard blob-scanning approach would produce collisions (all blocks
    /// get the same trie hash). For each squashed block at height K we
    /// substitute the per-height archival root hash recorded in
    /// `marf_squashed_blocks` so that the table maps each historical block to
    /// its own archival root.
    #[cfg(test)]
    pub fn read_root_to_block_table(&mut self) -> Result<HashMap<TrieHash, T>, Error> {
        let mut ret = self.inner_read_persisted_root_to_blocks()?;

        // Override entries for blocks in the squashed range.
        // All blocks at heights 0..=H share a single squash trie, so
        // `inner_read_persisted_root_to_blocks` maps them all to the same
        // trie hash. Replace those entries with the per-height archival
        // trie hashes stored during squashing.
        if let Some(info) = self.data.squash_info.clone() {
            for h in 0..=info.squash_height {
                let Some(bh) =
                    trie_sql::read_squashed_block_hash_by_height::<T>(self.sqlite_conn(), h)?
                else {
                    continue;
                };

                let Some(archival_trie_hash) =
                    trie_sql::read_squashed_block_root_hash_by_height(self.sqlite_conn(), h)?
                else {
                    continue;
                };

                ret.insert(archival_trie_hash, bh);
            }
        }

        let uncommitted_writes = match self.data.uncommitted_writes.take() {
            Some((bhh, trie_ram)) => {
                let ptr = TriePtr::new(set_backptr(TrieNodeID::Node256 as u8), 0, 0);

                let root_hash = trie_ram.read_node_hash(&ptr)?;

                ret.insert(root_hash, bhh.clone());
                Some((bhh, trie_ram))
            }
            _ => None,
        };

        self.data.uncommitted_writes = uncommitted_writes;

        Ok(ret)
    }

    /// internal procedure for locking a trie hash for work
    fn switch_trie(&mut self, bhh: &T, trie_buf: UncommittedState<T>) {
        trace!("Extended from {} to {}", &self.data.cur_block, bhh);

        // update internal structures
        self.data.set_block(bhh.clone(), None);
        self.clear_cached_ancestor_hashes_bytes();

        self.data.uncommitted_writes = Some((bhh.clone(), trie_buf));
    }

    /// Is the given block in the marf_data DB table, and is it part of the block history (i.e. it's not mined and
    /// its not unconfirmed)?
    pub fn has_confirmed_block(&self, bhh: &T) -> Result<bool, Error> {
        match trie_sql::get_confirmed_block_identifier(&self.db, bhh) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Is the given block in the marf_data DB table, and is it unconfirmed?
    pub fn has_unconfirmed_block(&self, bhh: &T) -> Result<bool, Error> {
        match trie_sql::get_unconfirmed_block_identifier(&self.db, bhh) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Is the given block represented in either the confirmed or unconfirmed block tables?
    /// The mined table is ignored.
    pub fn has_block(&self, bhh: &T) -> Result<bool, Error> {
        Ok(self.has_confirmed_block(bhh)? || self.has_unconfirmed_block(bhh)?)
    }

    /// Used for providing a option<block identifier> when re-opening a block --
    ///   because the previously open block may have been the uncommitted_writes block,
    ///   id may have been None.
    pub fn open_block_maybe_id(&mut self, bhh: &T, id: Option<u32>) -> Result<(), Error> {
        match id {
            Some(id) => self.open_block_known_id(bhh, id),
            None => self.open_block(bhh),
        }
    }

    /// Used for providing a block identifier when opening a block -- usually used
    ///   when following a backptr, which stores the block identifier directly.
    pub fn open_block_known_id(&mut self, bhh: &T, id: u32) -> Result<(), Error> {
        trace!(
            "open_block_known_id({},{}) (unconfirmed={:?},{}) from {},{:?} in {}",
            bhh,
            id,
            &self.unconfirmed_block_id,
            self.unconfirmed(),
            &self.data.cur_block,
            &self.data.cur_block_id,
            self.db_path,
        );
        if *bhh == self.data.cur_block && self.data.cur_block_id.is_some() {
            // no-op
            return Ok(());
        }

        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if uncommitted_bhh == bhh {
                panic!("BUG: passed id of a currently building block");
            }
        }

        // opening a different Trie than the one we're extending
        self.data.set_block(bhh.clone(), Some(id));
        Ok(())
    }

    /// Open a trie's block, identified by `bhh`.  Updates the internal state to point to it, so
    /// that all node reads will occur relative to it.
    pub fn open_block(&mut self, bhh: &T) -> Result<(), Error> {
        trace!(
            "open_block({}) (unconfirmed={:?},{}) in {}",
            bhh,
            &self.unconfirmed_block_id,
            self.unconfirmed(),
            self.db_path
        );

        if *bhh == self.data.cur_block && self.data.cur_block_id.is_some() {
            // no-op
            if self.unconfirmed()
                && self.data.cur_block_id
                    == trie_sql::get_unconfirmed_block_identifier(&self.db, bhh)?
            {
                test_debug!(
                    "{} unconfirmed trie block ID is {:?}",
                    bhh,
                    &self.data.cur_block_id
                );
                self.unconfirmed_block_id = self.data.cur_block_id;
            }

            return Ok(());
        }

        let sentinel = T::sentinel();
        if *bhh == sentinel {
            // just reset to newly opened state
            // did we write to the sentinel?
            let block_id_opt = self.get_block_id_caching(bhh).ok();
            self.data.set_block(sentinel, block_id_opt);
            return Ok(());
        }

        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if uncommitted_bhh == bhh {
                // nothing to do -- we're already ready.
                // just clear out.
                if self.unconfirmed()
                    && self.data.cur_block_id
                        == trie_sql::get_unconfirmed_block_identifier(&self.db, bhh)?
                {
                    test_debug!(
                        "{} unconfirmed trie block ID is {:?}",
                        bhh,
                        &self.data.cur_block_id
                    );
                    self.unconfirmed_block_id = self.data.cur_block_id;
                }
                self.data.set_block(bhh.clone(), None);
                return Ok(());
            }
        }

        if self.unconfirmed() {
            if let Some(block_id) = trie_sql::get_unconfirmed_block_identifier(&self.db, bhh)? {
                // this is an unconfirmed trie being opened
                self.data.set_block(bhh.clone(), Some(block_id));

                // reads to this block will hit sqlite
                test_debug!("{} unconfirmed trie block ID is {}", bhh, block_id);
                self.unconfirmed_block_id = Some(block_id);
                return Ok(());
            }
        }

        // opening a different Trie than the one we're extending
        let block_id = self.get_block_id_caching(bhh).map_err(|e| {
            test_debug!("Failed to open {:?}: {:?}", bhh, e);
            e
        })?;

        self.data.set_block(bhh.clone(), Some(block_id));
        Ok(())
    }

    /// Return the block_identifier / row_id for a given bhh. If that bhh
    ///  is currently being extended, return None, since the row_id won't
    ///  be known until the extended trie is flushed.
    pub fn get_block_identifier(&mut self, bhh: &T) -> Option<u32> {
        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if bhh == uncommitted_bhh {
                return None;
            }
        }

        self.get_block_id_caching(bhh).ok()
    }

    /// Get the currently-open block identifier (its row ID)
    pub fn get_cur_block_identifier(&mut self) -> Result<u32, Error> {
        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if &self.data.cur_block == uncommitted_bhh {
                return Err(Error::RequestedIdentifierForExtensionTrie);
            }
        }

        self.data.cur_block_id.ok_or_else(|| Error::NotOpenedError)
    }

    /// Get the currently-open block hash
    pub fn get_cur_block(&self) -> T {
        self.data.cur_block.clone()
    }

    /// Get the currently-open block hash and block ID (row ID)
    pub fn get_cur_block_and_id(&self) -> (T, Option<u32>) {
        (self.data.cur_block.clone(), self.data.cur_block_id)
    }

    /// Get the block hash of a given block ID (i.e. row ID)
    pub fn get_block_from_local_id(&mut self, local_id: u32) -> Result<&T, Error> {
        let res = self.get_block_hash_caching(local_id);
        res
    }

    /// Get the TriePtr::ptr() value for the root node in the currently-open block.
    pub fn root_ptr(&self) -> u64 {
        if let Some((ref uncommitted_bhh, _)) = self.data.uncommitted_writes {
            if &self.data.cur_block == uncommitted_bhh {
                return 0;
            }
        }

        TrieStorageConnection::<T>::root_ptr_disk()
    }

    /// Get a TriePtr to the currently-open block's trie's root node.
    pub fn root_trieptr(&self) -> TriePtr {
        TriePtr::new(TrieNodeID::Node256 as u8, 0, self.root_ptr())
    }

    /// Get the TriePtr::ptr() value for a trie's root node if the node is stored to disk.
    pub fn root_ptr_disk() -> u64 {
        blob_layout::ROOT_NODE_OFFSET as u64
    }

    /// Read a node's children's hashes into the provided <Write> implementation.
    /// This only works for intermediate nodes and leafs (the latter of which have no children).
    ///
    /// This method is designed to only access hashes that are either (1) in this Trie, or (2) in
    /// RAM already (i.e. as part of the block map)
    ///
    /// This means that the hash of a node that is in a previous Trie will _not_ be its
    /// hash (as that would require a disk access), but would instead be the root hash of the Trie
    /// that contains it.  While this makes the Merkle proof construction a bit more complicated,
    /// it _significantly_ improves the performance of this method (which is crucial since this is on
    /// the write path, which must be as short as possible).
    ///
    /// Rules:
    /// If a node is empty, pass in an empty hash.
    /// If a node is in this Trie, pass its hash.
    /// If a node is in a previous Trie, pass the root hash of its Trie.
    ///
    /// On err, S may point to a prior block.  The caller should call s.open(...) if an error
    /// occurs.
    ///
    /// NOTE: this method should only be called if `hash_calculation_mode` is set to
    /// `TrieHashCalculationMode::All` or `TrieHashCalculationMode::Immediate`.  There is no need
    /// to call if the hash mode is `::Deferred`.  The only way this gets called while not in
    /// `::Deferred` mode is when generating a Merkle proof.
    pub fn write_children_hashes<W: Write>(
        &mut self,
        node: &TrieNodeType,
        w: &mut W,
    ) -> Result<(), Error> {
        trace!("write_children_hashes for {:?}", node);

        let mut map = TrieSqlHashMapCursor {
            db: &self.db,
            cache: self.cache,
            unconfirmed: self.data.unconfirmed,
        };

        if let Some((ref uncommitted_bhh, ref mut uncommitted_trie)) = self.data.uncommitted_writes
        {
            if &self.data.cur_block == uncommitted_bhh {
                // storage currently points to uncommitted state
                return TrieStorageConnection::<T>::inner_write_children_hashes(
                    uncommitted_trie.trie_ram_mut(),
                    &mut map,
                    node,
                    w,
                );
            }
        }

        // storage points to committed state
        let block_id = self.data.cur_block_id.ok_or_else(|| {
            error!("Failed to get cur block as hash reader");
            Error::NotFoundError
        })?;
        if self.unconfirmed_block_id == Some(block_id) {
            // persisted unconfirmed tries store their data in SQLite even when external blobs are enabled
            let mut cursor = TrieSqlCursor {
                db: &self.db,
                block_id,
            };
            TrieStorageConnection::<T>::inner_write_children_hashes(&mut cursor, &mut map, node, w)
        } else if let Some(blobs) = self.blobs.as_mut() {
            // tries stored on file
            let mut cursor = TrieFileNodeHashReader::new(&self.db, blobs, block_id);
            TrieStorageConnection::<T>::inner_write_children_hashes(&mut cursor, &mut map, node, w)
        } else {
            // tries stored in DB
            let mut cursor = TrieSqlCursor {
                db: &self.db,
                block_id,
            };
            TrieStorageConnection::<T>::inner_write_children_hashes(&mut cursor, &mut map, node, w)
        }
    }

    /// Inner method for calculating a node's hash, by hashing its children.
    fn inner_write_children_hashes<W: Write, H: NodeHashReader, M: BlockMap>(
        hash_reader: &mut H,
        map: &mut M,
        node: &TrieNodeType,
        w: &mut W,
    ) -> Result<(), Error> {
        trace!("inner_write_children_hashes begin for node {:?}:", &node);
        for ptr in node.ptrs().iter() {
            if ptr.id() == TrieNodeID::Empty as u8 {
                // hash of empty string
                trace!(
                    "inner_write_children_hashes for node {:?}: {:?} empty",
                    &node,
                    &ptr
                );
                w.write_all(TrieHash::EMPTY.as_bytes())?;
            } else if !is_backptr(ptr.id()) {
                // hash is in the same block as this node
                let mut buf = Vec::with_capacity(TRIEHASH_ENCODED_SIZE);
                hash_reader.read_node_hash_bytes(ptr, &mut buf)?;
                trace!(
                    "inner_write_children_hashes for node {:?}: {:?} same block {}",
                    &node,
                    &ptr,
                    &to_hex(&buf)
                );
                w.write_all(&buf[..])?;
            } else {
                // hash is in a different block altogether, so we just use the ancestor block hash.  The
                // ptr.ptr() value points to the actual node in the ancestor block.
                let block_hash = map.get_block_hash_caching(ptr.back_block())?;
                trace!(
                    "inner_write_children_hashes for node {:?}: {:?} back block {:?}",
                    &node,
                    &ptr,
                    &block_hash
                );
                w.write_all(block_hash.as_bytes())?;
            }
        }
        trace!("inner_write_children_hashes end for node {:?}:", &node);

        Ok(())
    }

    /// read a persisted node's hash
    fn inner_read_persisted_node_hash(
        &mut self,
        block_id: u32,
        ptr: &TriePtr,
    ) -> Result<TrieHash, Error> {
        if self.unconfirmed_block_id == Some(block_id) {
            // read from unconfirmed trie
            test_debug!(
                "Read persisted node hash from unconfirmed block id {}",
                block_id
            );
            return trie_sql::get_node_hash_bytes(&self.db, block_id, ptr);
        }
        let node_hash = match self.blobs.as_mut() {
            Some(blobs) => blobs.get_node_hash_bytes(&self.db, block_id, ptr),
            None => trie_sql::get_node_hash_bytes(&self.db, block_id, ptr),
        }?;
        Ok(node_hash)
    }

    /// Read a persisted node's hash
    pub fn read_node_hash_bytes(&mut self, ptr: &TriePtr) -> Result<TrieHash, Error> {
        if let Some((ref uncommitted_bhh, ref mut trie_ram)) = self.data.uncommitted_writes {
            // special case
            if &self.data.cur_block == uncommitted_bhh {
                return trie_ram.read_node_hash(ptr);
            }
        }

        // some other block or ptr
        match self.data.cur_block_id {
            Some(block_id) => {
                let node_hash = self.inner_read_persisted_node_hash(block_id, ptr)?;
                Ok(node_hash)
            }
            None => {
                error!("Not found (no file is open)");
                Err(Error::NotFoundError)
            }
        }
    }

    /// Read a persisted node and its hash.
    pub fn read_nodetype(&mut self, ptr: &TriePtr) -> Result<(TrieNodeType, TrieHash), Error> {
        self.read_nodetype_maybe_hash(ptr, true)
    }

    /// Read a persisted node
    pub fn read_nodetype_nohash(&mut self, ptr: &TriePtr) -> Result<TrieNodeType, Error> {
        self.read_nodetype_maybe_hash(ptr, false)
            .map(|(node, _)| node)
    }

    /// Inner loop of [`TrieStorageConnection::inner_read_patched_persisted_nodetype`]
    fn inner_read_persisted_nodetype(
        &mut self,
        block_id: u32,
        ptr: &TriePtr,
        read_hash: bool,
    ) -> Result<(TrieNodeType, TrieHash), Error> {
        trace!(
            "inner_read_persisted_nodetype({block_id}): {ptr:?} (unconfirmed={:?},{})",
            &self.unconfirmed_block_id,
            self.unconfirmed()
        );
        if self.unconfirmed_block_id == Some(block_id) {
            trace!("Read persisted node from unconfirmed block id {block_id}");

            // read from unconfirmed trie
            if read_hash {
                return trie_sql::read_node_type(&self.db, block_id, ptr);
            } else {
                return trie_sql::read_node_type_nohash(&self.db, block_id, ptr)
                    .map(|node| (node, TrieHash([0u8; TRIEHASH_ENCODED_SIZE])));
            }
        }
        let (node_inst, node_hash) = match self.blobs.as_mut() {
            Some(blobs) => {
                if read_hash {
                    blobs.read_node_type(&self.db, block_id, ptr)?
                } else {
                    blobs
                        .read_node_type_nohash(&self.db, block_id, ptr)
                        .map(|node| (node, TrieHash([0u8; TRIEHASH_ENCODED_SIZE])))?
                }
            }
            None => {
                if read_hash {
                    trie_sql::read_node_type(&self.db, block_id, ptr)?
                } else {
                    trie_sql::read_node_type_nohash(&self.db, block_id, ptr)
                        .map(|node| (node, TrieHash([0u8; TRIEHASH_ENCODED_SIZE])))?
                }
            }
        };
        Ok((node_inst, node_hash))
    }

    /// Inner method for reading a node, and optionally its hash as well.
    /// Uses either the DB or the .blobs file, depending on which is configured.
    /// If `read_hash` is `false`, then the returned hash is just the empty hash of all 0's.
    fn inner_read_patched_persisted_nodetype(
        &mut self,
        mut block_id: u32,
        mut ptr: TriePtr,
        read_hash: bool,
    ) -> Result<(TrieNodeType, TrieHash), Error> {
        trace!(
            "inner_read_patched_persisted_nodetype({block_id}): {ptr:?} (unconfirmed={:?},{})",
            &self.unconfirmed_block_id,
            self.unconfirmed()
        );

        let cur_block_id = block_id;
        let mut node_hash_opt = None;
        let mut patches: Vec<(u32, TriePtr, TrieNodePatch)> = vec![];
        // Read one node beyond `MAX_PATCH_DEPTH` to also read the first non-patched node
        // if it isn't found earlier.
        for _ in 0..=MAX_PATCH_DEPTH {
            match self.inner_read_persisted_nodetype(block_id, &ptr, read_hash) {
                Ok((node, hash)) => {
                    patches.reverse();
                    let node = node.apply_patches(&patches, cur_block_id).ok_or_else(|| {
                        Error::CorruptionError("Failed to apply patches to node".to_string())
                    })?;
                    return Ok((node, node_hash_opt.unwrap_or(hash)));
                }
                Err(Error::Patch(hash_opt, node_patch)) => {
                    trace!(
                        "inner_read_patched_persisted_nodetype({block_id}): at {ptr:?} read patch {node_patch:?} (original hash is {hash_opt:?})"
                    );
                    let new_ptr = node_patch.ptr.from_backptr();
                    let new_block_id = node_patch.ptr.back_block();

                    patches.push((block_id, ptr, node_patch));

                    ptr = new_ptr;
                    block_id = new_block_id;
                    if node_hash_opt.is_none() {
                        node_hash_opt = hash_opt;
                    }
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        Err(Error::NodeTooDeep)
    }

    /// Read a node and optionally its hash.  If `read_hash` is false, then an empty hash will be
    /// returned
    /// NOTE: ptr will not be treated as a backptr -- the node returned will be from the
    /// currently-open trie.  However, if ptr refers to a patch node, then the base node and the
    /// one or more patch nodes written atop it will be loaded and used to reconstruct the new
    /// node.
    fn read_nodetype_maybe_hash(
        &mut self,
        ptr: &TriePtr,
        read_hash: bool,
    ) -> Result<(TrieNodeType, TrieHash), Error> {
        trace!("read_nodetype({:?}): {:?}", &self.data.cur_block, ptr);

        self.data.read_count += 1;
        if is_backptr(ptr.id()) {
            self.data.read_backptr_count += 1;
        } else if ptr.id() == TrieNodeID::Leaf as u8 {
            self.data.read_leaf_count += 1;
        } else {
            self.data.read_node_count += 1;
        }

        let clear_ptr = ptr.from_backptr();

        if let Some((ref uncommitted_bhh, ref mut uncommitted_trie)) = self.data.uncommitted_writes
        {
            // special case
            if &self.data.cur_block == uncommitted_bhh {
                return uncommitted_trie.read_nodetype(&clear_ptr);
            }
        }

        // some other block
        match self.data.cur_block_id {
            Some(id) => {
                let (node_inst, node_hash) =
                    self.inner_read_patched_persisted_nodetype(id, clear_ptr, read_hash)?;

                Ok((node_inst, node_hash))
            }
            None => {
                debug!("Not found (no file is open)");
                Err(Error::NotFoundError)
            }
        }
    }

    /// Store a node and its hash to the uncommitted state at the given
    /// in-memory node index.
    ///
    /// Panics if the uncommitted state is not instantiated or if the
    /// current block does not match the uncommitted block.
    pub fn write_nodetype(
        &mut self,
        node_array_ptr: u32,
        node: &TrieNodeType,
        hash: TrieHash,
    ) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }

        trace!(
            "write_nodetype({:?}): at {}: {:?} {:?}",
            &self.data.cur_block,
            node_array_ptr,
            &hash,
            node
        );

        self.data.write_count += 1;
        match node {
            TrieNodeType::Leaf(_) => {
                self.data.write_leaf_count += 1;
            }
            _ => {
                self.data.write_node_count += 1;
            }
        }

        // Only allow writes when the cur_block is the current in-RAM extending block.
        if let Some((ref uncommitted_bhh, ref mut uncommitted_trie)) = self.data.uncommitted_writes
        {
            if &self.data.cur_block == uncommitted_bhh {
                return uncommitted_trie.write_nodetype(node_array_ptr, node, hash);
            }
        }

        panic!(
            "Tried to write to another Trie besides the currently-buffered one.  This should never happen -- only flush() can write to disk!"
        );
    }

    /// Store a node and its hash to uncommitted state at the given
    /// in-memory node index.
    pub fn write_node<N: TrieNode + std::fmt::Debug>(
        &mut self,
        node_array_ptr: u32,
        node: &N,
        hash: TrieHash,
    ) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }

        let node_type = node.as_trie_node_type();
        self.write_nodetype(node_array_ptr, &node_type, hash)
    }

    /// Store only a node hash to the uncommitted state.
    /// If the uncommitted state is not instantiated, then this panics.
    pub fn write_node_hash(&mut self, node_array_ptr: u32, hash: TrieHash) -> Result<(), Error> {
        if self.data.readonly {
            return Err(Error::ReadOnlyError);
        }

        // Only allow writes when the cur_block is the current in-RAM extending block.
        if let Some((ref uncommitted_bhh, ref mut uncommitted_trie)) = self.data.uncommitted_writes
        {
            if &self.data.cur_block == uncommitted_bhh {
                return uncommitted_trie.write_node_hash(node_array_ptr, hash);
            }
        }

        panic!(
            "Tried to write to another Trie besides the currently-buffered one.  This should never happen -- only flush() can write to disk!"
        );
    }

    /// Get the next node index into which a node will be inserted in the
    /// uncommitted state.
    ///
    /// Panics if there is no uncommitted state instantiated.
    pub fn last_ptr(&mut self) -> Result<u32, Error> {
        if let Some((_, ref mut uncommitted_trie)) = self.data.uncommitted_writes {
            uncommitted_trie.last_ptr()
        } else {
            panic!("Cannot allocate new ptrs in a Trie that is not in RAM");
        }
    }

    /// Count up the number of trie blocks this storage represents
    pub fn num_blocks(&self) -> usize {
        let result = if self.data.uncommitted_writes.is_some() {
            1
        } else {
            0
        };
        result
            + (trie_sql::count_blocks(&self.db)
                .expect("Corruption: SQL Error on a non-fallible query.") as usize)
    }

    #[cfg(test)]
    pub fn transient_data(&self) -> &TrieStorageTransientData<T> {
        self.data
    }

    #[cfg(test)]
    pub fn transient_data_mut(&mut self) -> &mut TrieStorageTransientData<T> {
        self.data
    }
}
