// =============================================================================
// File: crates/nxdb/src/morton_octree_3d.rs
// Purpose: Clean-room 63-bit 3D Morton Z-order codec (21 bits/axis) and
//          exact-AABB-pruned 3D Morton-Octree spatial index supporting `insert`,
//          exact Euclidean `range_query` (100% recall vs. brute force), and
//          best-first `knn_query` (deterministic tie-breaking by `point_id`).
// Security: CWE-20 (strict finite-coordinate, non-degenerate bounds, and axis
//           range validation), CWE-400 (explicit max point cap & clamped k).
// Dependencies: Rust std only (zero unsafe, zero external crates).
// =============================================================================

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;

/// Bits allocated per spatial axis inside a 63-bit Morton code.
pub const MORTON_BITS_PER_AXIS: u32 = 21;
/// Maximum quantized coordinate per axis (`(1 << 21) - 1 = 0x1F_FFFF`).
pub const MORTON_MAX_COORD: u32 = (1u32 << MORTON_BITS_PER_AXIS) - 1;
/// Maximum valid 63-bit Morton code (`(1 << 63) - 1`; bit 63 is always zero).
pub const MORTON_MAX_CODE: u64 = (1u64 << (MORTON_BITS_PER_AXIS * 3)) - 1;
/// Default point-count cap guarding memory usage (`CWE-400`).
pub const DEFAULT_MAX_POINTS: usize = 1_000_000;
/// Hard ceiling for configurable `max_points` (`CWE-400`).
pub const HARD_MAX_POINTS: usize = 4_000_000;

const LEAF_CAPACITY: usize = 16;
const ROOT_LEVEL: u32 = MORTON_BITS_PER_AXIS - 1; // 20 => shifts by 60 bits down to 0

/// Errors returned by Morton codec and 3D spatial index operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpatialError {
    CoordOutOfRange { axis: &'static str, value: u32 },
    InvalidMortonCode(u64),
    NonFiniteValue(&'static str),
    DegenerateBounds { axis: usize },
    PointOutOfBounds { axis: usize },
    InvalidRadius,
    InvalidCapacity(usize),
    CapacityExceeded(usize),
}

impl fmt::Display for SpatialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoordOutOfRange { axis, value } => {
                write!(f, "morton axis {axis} coordinate {value} exceeds {MORTON_MAX_COORD:#x}")
            }
            Self::InvalidMortonCode(code) => {
                write!(f, "morton code {code:#x} exceeds 63-bit ceiling")
            }
            Self::NonFiniteValue(ctx) => write!(f, "non-finite floating-point value in {ctx}"),
            Self::DegenerateBounds { axis } => {
                write!(f, "bounds on axis {axis} must be finite with max > min and finite span")
            }
            Self::PointOutOfBounds { axis } => {
                write!(f, "point coordinate on axis {axis} lies outside bounds")
            }
            Self::InvalidRadius => write!(f, "radius must be finite and >= 0"),
            Self::InvalidCapacity(cap) => {
                write!(f, "max_points {cap} must be in 1..={HARD_MAX_POINTS}")
            }
            Self::CapacityExceeded(cap) => {
                write!(f, "spatial index reached configured cap of {cap} points")
            }
        }
    }
}

impl std::error::Error for SpatialError {}

/// Spreads the low 21 bits of `v` into every third bit (`0, 3, 6, ..., 60`).
#[inline]
fn spread_bits_21(v: u32) -> u64 {
    let mut x = u64::from(v & MORTON_MAX_COORD);
    x = (x | (x << 32)) & 0x001F_0000_0000_FFFF;
    x = (x | (x << 16)) & 0x001F_0000_FF00_00FF;
    x = (x | (x << 8)) & 0x100F_00F0_0F00_F00F;
    x = (x | (x << 4)) & 0x10C3_0C30_C30C_30C3;
    x = (x | (x << 2)) & 0x1249_2492_4924_9249;
    x
}

/// Compacts every third bit (`0, 3, 6, ..., 60`) back into the low 21 bits.
#[inline]
fn compact_bits_21(mut x: u64) -> u32 {
    x &= 0x1249_2492_4924_9249;
    x = (x | (x >> 2)) & 0x10C3_0C30_C30C_30C3;
    x = (x | (x >> 4)) & 0x100F_00F0_0F00_F00F;
    x = (x | (x >> 8)) & 0x001F_0000_FF00_00FF;
    x = (x | (x >> 16)) & 0x001F_0000_0000_FFFF;
    x = (x | (x >> 32)) & 0x0000_0000_001F_FFFF;
    x as u32
}

/// Encodes `(x, y, z)` in `0..=0x1F_FFFF` into a 63-bit Z-order Morton code.
pub fn encode_morton_3d(x: u32, y: u32, z: u32) -> Result<u64, SpatialError> {
    if x > MORTON_MAX_COORD {
        return Err(SpatialError::CoordOutOfRange { axis: "x", value: x });
    }
    if y > MORTON_MAX_COORD {
        return Err(SpatialError::CoordOutOfRange { axis: "y", value: y });
    }
    if z > MORTON_MAX_COORD {
        return Err(SpatialError::CoordOutOfRange { axis: "z", value: z });
    }
    Ok(spread_bits_21(x) | (spread_bits_21(y) << 1) | (spread_bits_21(z) << 2))
}

/// Decodes a 63-bit Z-order Morton code back to exact `(x, y, z)` coordinates.
pub fn decode_morton_3d(code: u64) -> Result<(u32, u32, u32), SpatialError> {
    if code > MORTON_MAX_CODE {
        return Err(SpatialError::InvalidMortonCode(code));
    }
    Ok((
        compact_bits_21(code),
        compact_bits_21(code >> 1),
        compact_bits_21(code >> 2),
    ))
}

/// Validated finite axis-aligned 3D bounding box.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds3D {
    pub min: [f64; 3],
    pub max: [f64; 3],
}

impl Bounds3D {
    /// Constructs a validated finite bounding box with strictly positive finite span on every axis.
    pub fn new(min: [f64; 3], max: [f64; 3]) -> Result<Self, SpatialError> {
        for axis in 0..3 {
            if !min[axis].is_finite() || !max[axis].is_finite() {
                return Err(SpatialError::NonFiniteValue("bounds"));
            }
            let span = max[axis] - min[axis];
            if !span.is_finite() || span <= 0.0 {
                return Err(SpatialError::DegenerateBounds { axis });
            }
        }
        Ok(Self { min, max })
    }

    /// Validates that a 3D point is finite and falls within `[min, max]` on every axis.
    pub fn validate_point(&self, coords: [f64; 3]) -> Result<(), SpatialError> {
        for (axis, &c) in coords.iter().enumerate() {
            if !c.is_finite() {
                return Err(SpatialError::NonFiniteValue("point"));
            }
            if c < self.min[axis] || c > self.max[axis] {
                return Err(SpatialError::PointOutOfBounds { axis });
            }
        }
        Ok(())
    }

    /// Quantizes a validated point inside these bounds to `0..=0x1F_FFFF` per axis.
    pub fn quantize(&self, coords: [f64; 3]) -> Result<[u32; 3], SpatialError> {
        self.validate_point(coords)?;
        let max_q = f64::from(MORTON_MAX_COORD);
        let mut out = [0u32; 3];
        for axis in 0..3 {
            let span = self.max[axis] - self.min[axis];
            let t = ((coords[axis] - self.min[axis]) / span).clamp(0.0, 1.0);
            let q = (t * max_q).round().clamp(0.0, max_q);
            out[axis] = q as u32;
        }
        Ok(out)
    }
}

/// Stored point entry inside the 3D Morton-Octree.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MortonPoint {
    pub point_id: u64,
    pub coords: [f64; 3],
    pub morton_code: u64,
}

/// Search hit returned by `range_query` and `knn_query`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SearchHit {
    pub point_id: u64,
    pub coords: [f64; 3],
    pub dist_sq: f64,
    pub distance: f64,
}

#[derive(Debug, Clone, Copy)]
struct OrdF64(f64);

impl PartialEq for OrdF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0) == Ordering::Equal
    }
}

impl Eq for OrdF64 {}

impl PartialOrd for OrdF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrdF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeapCandidate {
    dist_sq: OrdF64,
    point_id: u64,
    morton_code: u64,
    coords_bits: [u64; 3],
}

impl Ord for HeapCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap order: largest distance (then largest point_id) popped first.
        self.dist_sq
            .cmp(&other.dist_sq)
            .then_with(|| self.point_id.cmp(&other.point_id))
            .then_with(|| self.morton_code.cmp(&other.morton_code))
    }
}

impl PartialOrd for HeapCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueueNode {
    min_dist_sq: OrdF64,
    node_idx: usize,
}

impl Ord for QueueNode {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering turns BinaryHeap into a min-heap by lower-bound distance.
        other
            .min_dist_sq
            .cmp(&self.min_dist_sq)
            .then_with(|| other.node_idx.cmp(&self.node_idx))
    }
}

impl PartialOrd for QueueNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
enum NodeKind {
    Leaf(Vec<MortonPoint>),
    Internal([Option<usize>; 8]),
}

#[derive(Debug, Clone)]
struct OctreeNode {
    level: u32,
    aabb_min: [f64; 3],
    aabb_max: [f64; 3],
    kind: NodeKind,
}

impl OctreeNode {
    fn new_leaf(level: u32, point: MortonPoint) -> Self {
        Self {
            level,
            aabb_min: point.coords,
            aabb_max: point.coords,
            kind: NodeKind::Leaf(vec![point]),
        }
    }

    fn expand_bounds(&mut self, coords: [f64; 3]) {
        for (axis, &coord) in coords.iter().enumerate() {
            if coord < self.aabb_min[axis] {
                self.aabb_min[axis] = coord;
            }
            if coord > self.aabb_max[axis] {
                self.aabb_max[axis] = coord;
            }
        }
    }
}

#[inline]
fn validate_finite_point(coords: [f64; 3], ctx: &'static str) -> Result<(), SpatialError> {
    if coords.iter().all(|c| c.is_finite()) {
        Ok(())
    } else {
        Err(SpatialError::NonFiniteValue(ctx))
    }
}

/// Exact squared Euclidean distance using fixed `(x, y, z)` summation order.
#[inline]
pub fn squared_distance_3d(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy) + dz * dz
}

/// Admissible lower bound on squared Euclidean distance from `point` to any point inside `[min, max]`.
/// Uses the exact same `(x, y, z)` summation order so IEEE-754 rounding remains monotonic.
#[inline]
fn aabb_min_dist_sq(aabb_min: [f64; 3], aabb_max: [f64; 3], point: [f64; 3]) -> f64 {
    let dx = (aabb_min[0] - point[0]).max(point[0] - aabb_max[0]).max(0.0);
    let dy = (aabb_min[1] - point[1]).max(point[1] - aabb_max[1]).max(0.0);
    let dz = (aabb_min[2] - point[2]).max(point[2] - aabb_max[2]).max(0.0);
    (dx * dx + dy * dy) + dz * dz
}

#[inline]
fn octant_for(morton_code: u64, level: u32) -> usize {
    ((morton_code >> (level * 3)) & 0x7) as usize
}

/// 3D Morton-Octree spatial index with exact tight node AABBs.
#[derive(Debug, Clone)]
pub struct MortonOctree3D {
    bounds: Bounds3D,
    max_points: usize,
    len: usize,
    root: Option<usize>,
    nodes: Vec<OctreeNode>,
}

impl MortonOctree3D {
    /// Creates a new empty 3D Morton-Octree with `DEFAULT_MAX_POINTS`.
    pub fn new(bounds: Bounds3D) -> Self {
        Self {
            bounds,
            max_points: DEFAULT_MAX_POINTS,
            len: 0,
            root: None,
            nodes: Vec::new(),
        }
    }

    /// Creates a new empty 3D Morton-Octree with an explicit point-count ceiling (`1..=HARD_MAX_POINTS`).
    pub fn with_max_points(bounds: Bounds3D, max_points: usize) -> Result<Self, SpatialError> {
        if max_points == 0 || max_points > HARD_MAX_POINTS {
            return Err(SpatialError::InvalidCapacity(max_points));
        }
        Ok(Self {
            bounds,
            max_points,
            len: 0,
            root: None,
            nodes: Vec::new(),
        })
    }

    pub fn bounds(&self) -> Bounds3D {
        self.bounds
    }

    pub fn max_points(&self) -> usize {
        self.max_points
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn leaf_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n.kind, NodeKind::Leaf(_)))
            .count()
    }

    pub fn max_depth(&self) -> usize {
        let Some(root) = self.root else {
            return 0;
        };
        let mut best = 1usize;
        let mut stack = vec![(root, 1usize)];
        while let Some((idx, depth)) = stack.pop() {
            best = best.max(depth);
            if let NodeKind::Internal(children) = &self.nodes[idx].kind {
                for child in children.iter().flatten() {
                    stack.push((*child, depth + 1));
                }
            }
        }
        best
    }

    /// Inserts a finite point inside the index bounds and returns its 63-bit Morton code.
    pub fn insert(&mut self, point_id: u64, coords: [f64; 3]) -> Result<u64, SpatialError> {
        if self.len >= self.max_points {
            return Err(SpatialError::CapacityExceeded(self.max_points));
        }
        let q = self.bounds.quantize(coords)?;
        let morton_code = encode_morton_3d(q[0], q[1], q[2])?;
        let entry = MortonPoint {
            point_id,
            coords,
            morton_code,
        };
        if let Some(root) = self.root {
            self.insert_into(root, entry);
        } else {
            self.nodes.push(OctreeNode::new_leaf(ROOT_LEVEL, entry));
            self.root = Some(0);
        }
        self.len += 1;
        Ok(morton_code)
    }

    fn insert_into(&mut self, start_idx: usize, entry: MortonPoint) {
        let mut node_idx = start_idx;
        loop {
            self.nodes[node_idx].expand_bounds(entry.coords);
            let level = self.nodes[node_idx].level;
            let split_existing = match &mut self.nodes[node_idx].kind {
                NodeKind::Leaf(points) => {
                    points.push(entry);
                    if points.len() <= LEAF_CAPACITY || level == 0 {
                        points.sort_unstable_by_key(|p| (p.morton_code, p.point_id));
                        return;
                    }
                    Some(std::mem::take(points))
                }
                NodeKind::Internal(children) => {
                    let oct = octant_for(entry.morton_code, level);
                    if let Some(child_idx) = children[oct] {
                        node_idx = child_idx;
                        None
                    } else {
                        let new_idx = self.nodes.len();
                        let child_level = level.saturating_sub(1);
                        self.nodes.push(OctreeNode::new_leaf(child_level, entry));
                        if let NodeKind::Internal(updated) = &mut self.nodes[node_idx].kind {
                            updated[oct] = Some(new_idx);
                        }
                        return;
                    }
                }
            };
            if let Some(existing) = split_existing {
                let mut children: [Option<usize>; 8] = [None; 8];
                let child_level = level - 1;
                for pt in existing {
                    let oct = octant_for(pt.morton_code, level);
                    if let Some(child_idx) = children[oct] {
                        self.nodes[child_idx].expand_bounds(pt.coords);
                        if let NodeKind::Leaf(child_pts) = &mut self.nodes[child_idx].kind {
                            child_pts.push(pt);
                        }
                    } else {
                        let new_idx = self.nodes.len();
                        self.nodes.push(OctreeNode::new_leaf(child_level, pt));
                        children[oct] = Some(new_idx);
                    }
                }
                for child_idx in children.iter().flatten() {
                    if let NodeKind::Leaf(child_pts) = &mut self.nodes[*child_idx].kind {
                        child_pts.sort_unstable_by_key(|p| (p.morton_code, p.point_id));
                    }
                }
                self.nodes[node_idx].kind = NodeKind::Internal(children);
                return;
            }
        }
    }

    /// Returns all points within exact Euclidean `radius` of `center`, ordered by `(dist_sq, point_id)`.
    pub fn range_query(&self, center: [f64; 3], radius: f64) -> Result<Vec<SearchHit>, SpatialError> {
        validate_finite_point(center, "range query center")?;
        if !radius.is_finite() || radius < 0.0 {
            return Err(SpatialError::InvalidRadius);
        }
        let Some(root) = self.root else {
            return Ok(Vec::new());
        };
        let radius_sq = radius * radius;
        let check_sq = radius_sq.is_finite();
        let mut hits = Vec::new();
        let mut stack = vec![root];

        while let Some(node_idx) = stack.pop() {
            let node = &self.nodes[node_idx];
            if check_sq && aabb_min_dist_sq(node.aabb_min, node.aabb_max, center) > radius_sq {
                continue;
            }
            match &node.kind {
                NodeKind::Leaf(points) => {
                    for pt in points {
                        let dist_sq = squared_distance_3d(pt.coords, center);
                        if !check_sq || dist_sq <= radius_sq {
                            hits.push(SearchHit {
                                point_id: pt.point_id,
                                coords: pt.coords,
                                dist_sq,
                                distance: dist_sq.sqrt(),
                            });
                        }
                    }
                }
                NodeKind::Internal(children) => {
                    for child in children.iter().flatten() {
                        stack.push(*child);
                    }
                }
            }
        }

        hits.sort_unstable_by(|a, b| {
            a.dist_sq
                .total_cmp(&b.dist_sq)
                .then_with(|| a.point_id.cmp(&b.point_id))
        });
        Ok(hits)
    }

    /// Returns the `k` nearest points to `center` using exact best-first branch-and-bound,
    /// deterministically ordered by `(dist_sq, point_id)`.
    pub fn knn_query(&self, center: [f64; 3], k: usize) -> Result<Vec<SearchHit>, SpatialError> {
        validate_finite_point(center, "knn query center")?;
        if k == 0 || self.is_empty() {
            return Ok(Vec::new());
        }
        let Some(root) = self.root else {
            return Ok(Vec::new());
        };
        let limit = k.min(self.len);
        let mut frontier = BinaryHeap::new();
        let root_node = &self.nodes[root];
        frontier.push(QueueNode {
            min_dist_sq: OrdF64(aabb_min_dist_sq(root_node.aabb_min, root_node.aabb_max, center)),
            node_idx: root,
        });
        let mut best: BinaryHeap<HeapCandidate> = BinaryHeap::with_capacity(limit);

        while let Some(item) = frontier.pop() {
            if best.len() == limit {
                if let Some(worst) = best.peek() {
                    if item.min_dist_sq > worst.dist_sq {
                        break;
                    }
                }
            }
            let node = &self.nodes[item.node_idx];
            match &node.kind {
                NodeKind::Leaf(points) => {
                    for pt in points {
                        let candidate = HeapCandidate {
                            dist_sq: OrdF64(squared_distance_3d(pt.coords, center)),
                            point_id: pt.point_id,
                            morton_code: pt.morton_code,
                            coords_bits: [pt.coords[0].to_bits(), pt.coords[1].to_bits(), pt.coords[2].to_bits()],
                        };
                        if best.len() < limit {
                            best.push(candidate);
                        } else if let Some(worst) = best.peek() {
                            if candidate < *worst {
                                best.pop();
                                best.push(candidate);
                            }
                        }
                    }
                }
                NodeKind::Internal(children) => {
                    for &child_idx in children.iter().flatten() {
                        let child = &self.nodes[child_idx];
                        let lb = OrdF64(aabb_min_dist_sq(child.aabb_min, child.aabb_max, center));
                        if best.len() == limit {
                            if let Some(worst) = best.peek() {
                                if lb > worst.dist_sq {
                                    continue;
                                }
                            }
                        }
                        frontier.push(QueueNode {
                            min_dist_sq: lb,
                            node_idx: child_idx,
                        });
                    }
                }
            }
        }

        let mut sorted: Vec<HeapCandidate> = best.into_vec();
        sorted.sort_unstable();
        Ok(sorted
            .into_iter()
            .map(|c| SearchHit {
                point_id: c.point_id,
                coords: [
                    f64::from_bits(c.coords_bits[0]),
                    f64::from_bits(c.coords_bits[1]),
                    f64::from_bits(c.coords_bits[2]),
                ],
                dist_sq: c.dist_sq.0,
                distance: c.dist_sq.0.sqrt(),
            })
            .collect())
    }

    /// Returns all `(morton_code, point_id)` pairs in Z-order traversal order.
    pub fn sorted_morton_codes(&self) -> Vec<(u64, u64)> {
        let Some(root) = self.root else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(self.len);
        let mut stack = vec![root];
        while let Some(idx) = stack.pop() {
            match &self.nodes[idx].kind {
                NodeKind::Leaf(points) => {
                    for pt in points {
                        out.push((pt.morton_code, pt.point_id));
                    }
                }
                NodeKind::Internal(children) => {
                    for child in children.iter().rev().flatten() {
                        stack.push(*child);
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_f64(&mut self, lo: f64, hi: f64) -> f64 {
            let unit = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
            lo + unit * (hi - lo)
        }
    }

    fn brute_range(points: &[(u64, [f64; 3])], center: [f64; 3], radius: f64) -> Vec<u64> {
        let r2 = radius * radius;
        let check_sq = r2.is_finite();
        let mut hits: Vec<(f64, u64)> = points
            .iter()
            .filter_map(|&(id, coords)| {
                let d2 = squared_distance_3d(coords, center);
                if !check_sq || d2 <= r2 {
                    Some((d2, id))
                } else {
                    None
                }
            })
            .collect();
        hits.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        hits.into_iter().map(|(_, id)| id).collect()
    }

    fn brute_knn(points: &[(u64, [f64; 3])], center: [f64; 3], k: usize) -> Vec<u64> {
        let mut hits: Vec<(f64, u64)> = points
            .iter()
            .map(|&(id, coords)| (squared_distance_3d(coords, center), id))
            .collect();
        hits.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        hits.truncate(k);
        hits.into_iter().map(|(_, id)| id).collect()
    }

    #[test]
    fn morton_bijection_corners_and_single_bits() {
        assert_eq!(encode_morton_3d(0, 0, 0).unwrap(), 0);
        assert_eq!(decode_morton_3d(0).unwrap(), (0, 0, 0));

        assert_eq!(
            encode_morton_3d(MORTON_MAX_COORD, MORTON_MAX_COORD, MORTON_MAX_COORD).unwrap(),
            MORTON_MAX_CODE
        );
        assert_eq!(
            decode_morton_3d(MORTON_MAX_CODE).unwrap(),
            (MORTON_MAX_COORD, MORTON_MAX_COORD, MORTON_MAX_COORD)
        );

        for bit in 0..MORTON_BITS_PER_AXIS {
            let v = 1u32 << bit;
            let cx = encode_morton_3d(v, 0, 0).unwrap();
            let cy = encode_morton_3d(0, v, 0).unwrap();
            let cz = encode_morton_3d(0, 0, v).unwrap();
            assert_eq!(cx, 1u64 << (bit * 3));
            assert_eq!(cy, 1u64 << (bit * 3 + 1));
            assert_eq!(cz, 1u64 << (bit * 3 + 2));
            assert_eq!(decode_morton_3d(cx).unwrap(), (v, 0, 0));
            assert_eq!(decode_morton_3d(cy).unwrap(), (0, v, 0));
            assert_eq!(decode_morton_3d(cz).unwrap(), (0, 0, v));
            assert_eq!(decode_morton_3d(cx | cy | cz).unwrap(), (v, v, v));
        }
    }

    #[test]
    fn morton_bijection_deterministic_sweep() {
        let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
        for _ in 0..20_000 {
            let x = (rng.next_u64() as u32) & MORTON_MAX_COORD;
            let y = (rng.next_u64() as u32) & MORTON_MAX_COORD;
            let z = (rng.next_u64() as u32) & MORTON_MAX_COORD;
            let code = encode_morton_3d(x, y, z).unwrap();
            assert!(code <= MORTON_MAX_CODE);
            assert_eq!(decode_morton_3d(code).unwrap(), (x, y, z));
        }
    }

    #[test]
    fn morton_rejects_out_of_range_and_bit63() {
        let over = MORTON_MAX_COORD + 1;
        assert_eq!(
            encode_morton_3d(over, 0, 0),
            Err(SpatialError::CoordOutOfRange { axis: "x", value: over })
        );
        assert_eq!(
            encode_morton_3d(0, u32::MAX, 0),
            Err(SpatialError::CoordOutOfRange {
                axis: "y",
                value: u32::MAX
            })
        );
        assert_eq!(
            encode_morton_3d(0, 0, over),
            Err(SpatialError::CoordOutOfRange { axis: "z", value: over })
        );
        assert_eq!(
            decode_morton_3d(1u64 << 63),
            Err(SpatialError::InvalidMortonCode(1u64 << 63))
        );
        assert_eq!(
            decode_morton_3d(u64::MAX),
            Err(SpatialError::InvalidMortonCode(u64::MAX))
        );
    }

    #[test]
    fn bounds_and_capacity_validation() {
        assert_eq!(
            Bounds3D::new([f64::NAN, 0.0, 0.0], [1.0, 1.0, 1.0]),
            Err(SpatialError::NonFiniteValue("bounds"))
        );
        assert_eq!(
            Bounds3D::new([0.0, 0.0, 0.0], [f64::INFINITY, 1.0, 1.0]),
            Err(SpatialError::NonFiniteValue("bounds"))
        );
        assert_eq!(
            Bounds3D::new([1.0, 0.0, 0.0], [1.0, 1.0, 1.0]),
            Err(SpatialError::DegenerateBounds { axis: 0 })
        );
        assert_eq!(
            Bounds3D::new([0.0, 2.0, 0.0], [1.0, 1.0, 1.0]),
            Err(SpatialError::DegenerateBounds { axis: 1 })
        );
        assert_eq!(
            Bounds3D::new([-1e308, 0.0, 0.0], [1e308, 1.0, 1.0]),
            Err(SpatialError::DegenerateBounds { axis: 0 })
        );

        let b = Bounds3D::new([-10.0, -10.0, -10.0], [10.0, 10.0, 10.0]).unwrap();
        assert_eq!(
            MortonOctree3D::with_max_points(b, 0).unwrap_err(),
            SpatialError::InvalidCapacity(0)
        );
        assert_eq!(
            MortonOctree3D::with_max_points(b, HARD_MAX_POINTS + 1).unwrap_err(),
            SpatialError::InvalidCapacity(HARD_MAX_POINTS + 1)
        );

        let mut idx = MortonOctree3D::with_max_points(b, 2).unwrap();
        assert_eq!(
            idx.insert(1, [f64::NAN, 0.0, 0.0]),
            Err(SpatialError::NonFiniteValue("point"))
        );
        assert_eq!(
            idx.insert(1, [0.0, 10.001, 0.0]),
            Err(SpatialError::PointOutOfBounds { axis: 1 })
        );
        idx.insert(1, [0.0, 0.0, 0.0]).unwrap();
        idx.insert(2, [1.0, 1.0, 1.0]).unwrap();
        assert_eq!(idx.insert(3, [2.0, 2.0, 2.0]), Err(SpatialError::CapacityExceeded(2)));
        assert_eq!(idx.range_query([0.0, 0.0, 0.0], -1.0), Err(SpatialError::InvalidRadius));
        assert_eq!(
            idx.range_query([0.0, 0.0, 0.0], f64::INFINITY),
            Err(SpatialError::InvalidRadius)
        );
        assert_eq!(
            idx.knn_query([f64::NEG_INFINITY, 0.0, 0.0], 1),
            Err(SpatialError::NonFiniteValue("knn query center"))
        );
    }

    #[test]
    fn range_query_exact_100pct_recall_vs_brute_force() {
        let bounds = Bounds3D::new([-100.0, -100.0, -100.0], [100.0, 100.0, 100.0]).unwrap();
        let mut idx = MortonOctree3D::new(bounds);
        let mut rng = XorShift64(0xCAFE_BABE_1234_5678);
        let mut pts = Vec::with_capacity(2_000);
        for id in 0..2_000u64 {
            let c = [
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
            ];
            idx.insert(id, c).unwrap();
            pts.push((id, c));
        }

        let radii = [0.0, 1.5, 12.0, 40.0, 250.0];
        let mut total_expected = 0usize;
        let mut total_matched = 0usize;
        for _ in 0..50 {
            let center = [
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
            ];
            for &r in &radii {
                let got: Vec<u64> = idx
                    .range_query(center, r)
                    .unwrap()
                    .into_iter()
                    .map(|h| h.point_id)
                    .collect();
                let exp = brute_range(&pts, center, r);
                assert_eq!(got, exp, "range mismatch for radius={r}");
                total_expected += exp.len();
                total_matched += got.len();
            }
        }
        assert!(total_expected > 0);
        assert_eq!(total_matched, total_expected);
        let z_codes = idx.sorted_morton_codes();
        assert_eq!(z_codes.len(), 2_000);
        assert!(z_codes.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn knn_query_exact_recall_and_deterministic_tie_breaking() {
        let bounds = Bounds3D::new([-100.0, -100.0, -100.0], [100.0, 100.0, 100.0]).unwrap();
        let mut idx = MortonOctree3D::new(bounds);
        let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
        let mut pts = Vec::with_capacity(2_000);
        for id in 0..2_000u64 {
            let c = [
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
                rng.next_f64(-100.0, 100.0),
            ];
            idx.insert(id, c).unwrap();
            pts.push((id, c));
        }

        for &k in &[0usize, 1, 5, 16, 50, 2_500] {
            for _ in 0..50 {
                let center = [
                    rng.next_f64(-100.0, 100.0),
                    rng.next_f64(-100.0, 100.0),
                    rng.next_f64(-100.0, 100.0),
                ];
                let got: Vec<u64> = idx
                    .knn_query(center, k)
                    .unwrap()
                    .into_iter()
                    .map(|h| h.point_id)
                    .collect();
                let exp = brute_knn(&pts, center, k);
                assert_eq!(got, exp, "knn mismatch for k={k}");
            }
        }
        assert!(idx.knn_query([0.0, 0.0, 0.0], usize::MAX).unwrap().len() == 2_000);

        // Equidistant tie-breaking must be strictly deterministic by ascending point_id.
        let mut tie_idx = MortonOctree3D::new(bounds);
        let ring = [
            (42u64, [1.0, 0.0, 0.0]),
            (7, [-1.0, 0.0, 0.0]),
            (19, [0.0, 1.0, 0.0]),
            (3, [0.0, -1.0, 0.0]),
            (99, [0.0, 0.0, 1.0]),
            (11, [0.0, 0.0, -1.0]),
        ];
        for (id, coords) in ring {
            tie_idx.insert(id, coords).unwrap();
        }
        let ids: Vec<u64> = tie_idx
            .knn_query([0.0, 0.0, 0.0], 4)
            .unwrap()
            .into_iter()
            .map(|h| h.point_id)
            .collect();
        assert_eq!(ids, vec![3, 7, 11, 19]);
    }

    #[test]
    fn duplicate_and_sub_quantization_points_terminate_and_match() {
        let bounds = Bounds3D::new([0.0, 0.0, 0.0], [10.0, 10.0, 10.0]).unwrap();
        let mut idx = MortonOctree3D::new(bounds);
        let mut pts = Vec::new();
        for id in 0..50u64 {
            let c = [5.0 + (id as f64) * 1e-12, 5.0, 5.0];
            idx.insert(id, c).unwrap();
            pts.push((id, c));
        }
        for id in 50..80u64 {
            let c = [5.0, 5.0, 5.0];
            idx.insert(id, c).unwrap();
            pts.push((id, c));
        }
        assert_eq!(idx.len(), 80);
        assert!(idx.max_depth() <= (MORTON_BITS_PER_AXIS as usize + 1));

        let got_range: Vec<u64> = idx
            .range_query([5.0, 5.0, 5.0], 0.0)
            .unwrap()
            .into_iter()
            .map(|h| h.point_id)
            .collect();
        assert_eq!(got_range, brute_range(&pts, [5.0, 5.0, 5.0], 0.0));

        let got_knn: Vec<u64> = idx
            .knn_query([5.0, 5.0, 5.0], 10)
            .unwrap()
            .into_iter()
            .map(|h| h.point_id)
            .collect();
        assert_eq!(got_knn, brute_knn(&pts, [5.0, 5.0, 5.0], 10));
    }
}
