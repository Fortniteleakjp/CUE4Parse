using System.Text;
using CUE4Parse.Compression;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.UE4.Exceptions;
using CUE4Parse.UE4.Objects.Core.Misc;
using CUE4Parse.UE4.Readers;
using CUE4Parse.UE4.Versions;
using CUE4Parse.Utils;

namespace CUE4Parse.UE4.IO.Objects
{
    [Flags]
    public enum EIoStoreTocReadOptions
    {
        Default,
        ReadDirectoryIndex	= 1 << 0,
        ReadTocMeta			= 1 << 1,
        ReadAll				= ReadDirectoryIndex | ReadTocMeta
    }

    public class FIoStoreTocResource
    {
        private readonly FArchive? _tocAr;
        public readonly FIoStoreTocHeader Header;
        public FIoChunkId[] ChunkIds { get; private set; }
        public readonly FIoOffsetAndLength[] ChunkOffsetLengths;
        public readonly int[]? ChunkPerfectHashSeeds;
        public readonly int[]? ChunkIndicesWithoutPerfectHash;
        public readonly FIoStoreTocCompressedBlockEntry[] CompressionBlocks;
        public readonly CompressionMethod[] CompressionMethods;
        public readonly EIoEncryptionMethod EncryptionMethod;
        public readonly FIoStoreEncryptionIV[] EncryptionIVs;
        /// <summary>EncryptedTocSections: ランタイムブロック（チャンクID＋ディレクトリインデックス）とツーリングブロック（メタ＋ソースハッシュ）の IV</summary>
        public readonly FIoStoreEncryptionIV[] TocSectionsIVs = [];
        /// <summary>TocPatchFlags: パッチコンテナの TOC エントリごとのフラグ（本家と同じ型）</summary>
        public readonly EIoStoreTocPatchFlags[]? PatchFlags;
        private byte[]? _encryptedChunkIds;
        private byte[]? _encryptedToolingSections;
        public bool HasEncryptedSectionsPending => _encryptedChunkIds != null;

        public byte[]? GetDirectoryIndexBuffer()
        {
            if (_tocAr == null || DirectoryIndexBufferOffset == -1)
                return null;

            if (_tocAr.Game is GAME_TheFinals or GAME_TheFinalsTencent or GAME_ArcRaiders)
            {
                var readOffset = DirectoryIndexBufferOffset & ~((long) Aes.ALIGN - 1);
                var dataOffset = DirectoryIndexBufferOffset - readOffset;
                var readSize = (dataOffset + Header.DirectoryIndexSize).Align(Aes.ALIGN);
                var decrypted = _tocAr.ReadBytesAt(readOffset, (int) readSize).Decrypt(new FAesKey("0x5A4741BC469E10E569D48057B7AB43320388C9748759663BB5D13E201CA2052E"));
                return dataOffset == 0 && Header.DirectoryIndexSize == decrypted.Length ? decrypted : decrypted[(int) dataOffset..(int) (dataOffset + Header.DirectoryIndexSize)];
            }

            return _tocAr.ReadBytesAt(DirectoryIndexBufferOffset, (int) Header.DirectoryIndexSize);
        }
        public readonly long DirectoryIndexBufferOffset = -1;
        public readonly long DirectoryIndexBufferSize = -1;
        public FIoStoreTocEntryMeta[]? ChunkMetas { get; private set; }

        /// <summary>
        /// EncryptedTocSections: キーが分かった時点でチャンクID（とチャンクメタ）を復号する。
        /// ディレクトリインデックスはチャンクIDの CTR カウンタの続きなので <see cref="DecryptDirectoryIndex"/> 側で復号する。
        /// 本家は Mount 冒頭でキー未確定のまま呼ぶ形なので、キーが無いときは何もしないで後回しにする。
        /// </summary>
        public void DecryptSections(FAesKey? key)
        {
            if (_encryptedChunkIds == null || key == null) return;

            var runtimeIv = TocSectionsIVs.Length > FIoStoreTocHeader.RuntimeBlockIVIdx ? TocSectionsIVs[FIoStoreTocHeader.RuntimeBlockIVIdx].Bytes : new byte[FIoStoreEncryptionIV.Size];
            var chunkIds = _encryptedChunkIds.CryptCtr(0, _encryptedChunkIds.Length, key, runtimeIv);
            using (var chunkIdsAr = new FByteArchive("ChunkIds", chunkIds))
                ChunkIds = chunkIdsAr.ReadArray<FIoChunkId>((int) Header.TocEntryCount);
            _encryptedChunkIds = null;

            if (_encryptedToolingSections != null)
            {
                var toolingIv = TocSectionsIVs.Length > FIoStoreTocHeader.ToolingBlockIVIdx ? TocSectionsIVs[FIoStoreTocHeader.ToolingBlockIVIdx].Bytes : new byte[FIoStoreEncryptionIV.Size];
                var tooling = _encryptedToolingSections.CryptCtr(0, _encryptedToolingSections.Length, key, toolingIv);
                using var toolingAr = new FByteArchive("ChunkMetas", tooling);
                ChunkMetas = new FIoStoreTocEntryMeta[Header.TocEntryCount];
                for (var i = 0; i < Header.TocEntryCount; i++)
                    ChunkMetas[i] = new FIoStoreTocEntryMeta(toolingAr, true);
                _encryptedToolingSections = null;
            }
        }

        /// <summary>EncryptedTocSections: ディレクトリインデックスは AES-CTR ランタイムブロック内でチャンクIDの直後に続く。</summary>
        public byte[] DecryptDirectoryIndex(byte[] bytes, int beginOffset, int count, FAesKey key)
        {
            var runtimeIv = TocSectionsIVs[FIoStoreTocHeader.RuntimeBlockIVIdx].Bytes;
            return bytes.CryptCtr(beginOffset, count, key, runtimeIv, Header.ChunkIdsSize / (uint) Aes.ALIGN);
        }

        public FIoStoreTocResource(FArchive Ar, EIoStoreTocReadOptions readOptions = EIoStoreTocReadOptions.Default)
        {
            _tocAr = Ar;
            var streamBuffer = new byte[Ar.Length];
            Ar.Read(streamBuffer, 0, streamBuffer.Length);

            if (Ar.Game is GAME_TheFinals or GAME_TheFinalsTencent or GAME_ArcRaiders)
            {
                var decrypted = streamBuffer.Decrypt(FIoStoreTocHeader.SIZE, (int) (Ar.Length - FIoStoreTocHeader.SIZE), new FAesKey("0x5A4741BC469E10E569D48057B7AB43320388C9748759663BB5D13E201CA2052E"));
                Array.Copy(decrypted, 0, streamBuffer, FIoStoreTocHeader.SIZE, decrypted.Length);
            }

            using var archive = new FByteArchive(Ar.Name, streamBuffer, Ar.Versions);

            // Header
            Header = new FIoStoreTocHeader(archive);

            if (Header.Version < EIoStoreTocVersion.PartitionSize)
            {
                Header.PartitionCount = 1;
                Header.PartitionSize = ulong.MaxValue;
            }

            if (Header.Version < EIoStoreTocVersion.ContainerEncryptionMethod)
            {
                Header.EncryptionMethod = Header.ContainerFlags.HasFlag(EIoContainerFlags.Encrypted) ? EIoEncryptionMethod.AES : EIoEncryptionMethod.None;
                Header.EncryptionIVCount = 0;
            }

            // Chunk IDs, encrypted with the directory index from EncryptedTocSections
            if (Header.HasEncryptedTocSections())
            {
                _encryptedChunkIds = archive.ReadBytes((int) Header.ChunkIdsSize);
                ChunkIds = new FIoChunkId[Header.TocEntryCount];
            }
            else
            {
                ChunkIds = archive.ReadArray<FIoChunkId>((int) Header.TocEntryCount);
            }

            // Chunk offsets
            ChunkOffsetLengths = archive.ReadArray<FIoOffsetAndLength>((int) Header.TocEntryCount);

            if (Ar.Game == GAME_NeedForSpeedMobile && !Ar.Name.EndsWith("global.utoc"))
            {
                archive.Position -= Header.TocEntryCount * 10;
                var len = ((int) Header.TocEntryCount * 10).Align(16);
                var data = archive.ReadArray<byte>(len).Decrypt(new FAesKey("0xB71C91417A3790F27BE3852C6775EBF39D88BEABC0CDDCF721F7B2F0CA69FA12"));
                using var chunksAr = new FByteArchive("ChunkOffsetLengths", data);
                ChunkOffsetLengths = chunksAr.ReadArray<FIoOffsetAndLength>((int) Header.TocEntryCount);
            }

            // Chunk perfect hash map
            uint perfectHashSeedsCount = 0;
            uint chunksWithoutPerfectHashCount = 0;
            if (Header.Version >= EIoStoreTocVersion.PerfectHashWithOverflow)
            {
                perfectHashSeedsCount = Header.TocChunkPerfectHashSeedsCount;
                chunksWithoutPerfectHashCount = Header.TocChunksWithoutPerfectHashCount;
            }
            else if (Header.Version >= EIoStoreTocVersion.PerfectHash)
            {
                perfectHashSeedsCount = Header.TocChunkPerfectHashSeedsCount;
            }
            if (perfectHashSeedsCount > 0)
            {
                ChunkPerfectHashSeeds = archive.ReadArray<int>((int) perfectHashSeedsCount);
            }
            if (chunksWithoutPerfectHashCount > 0)
            {
                ChunkIndicesWithoutPerfectHash = archive.ReadArray<int>((int) chunksWithoutPerfectHashCount);
            }

            // Compression blocks
            var isFragPunk = archive.Game == GAME_FragPunk;
            if (!isFragPunk)
            {
                CompressionBlocks = archive.ReadArray<FIoStoreTocCompressedBlockEntry>(
                    (int) Header.TocCompressedBlockEntryCount);
            }
            else
            {
                CompressionBlocks = new FIoStoreTocCompressedBlockEntry[Header.TocCompressedBlockEntryCount];
                for (var i = 0; i < Header.TocCompressedBlockEntryCount; i++)
                {
                    CompressionBlocks[i] = new FIoStoreTocCompressedBlockEntry(archive);
                    archive.Position += 4;
                }
            }

            var directoryIndexIVCount = !Header.HasTocSectionsLayout && Header.ContainerFlags.HasFlag(EIoContainerFlags.Indexed) ? 1 : 0;
            var expectedIVCount = Header.EncryptionMethodNeedsStoredIVs() ? Header.TocCompressedBlockEntryCount + directoryIndexIVCount : 0;

            if (Header.EncryptionIVCount != expectedIVCount)
                throw new ParserException(Ar, $"TOC has {Header.EncryptionIVCount} encryption IVs but {Header.EncryptionMethod} over {Header.TocCompressedBlockEntryCount} compression bocks needs {expectedIVCount}");

            EncryptionMethod = Header.EncryptionMethod;
            EncryptionIVs = Header.EncryptionIVCount > 0 ? archive.ReadArray((int)Header.EncryptionIVCount, () => new FIoStoreEncryptionIV(archive)) : [];
            var tocSectionIVCount = Header.GetTocSectionIVCount();
            if (tocSectionIVCount > 0)
                TocSectionsIVs = archive.ReadArray((int) tocSectionIVCount, () => new FIoStoreEncryptionIV(archive));

            // Compression methods
            var nameLength = (int) Header.CompressionMethodNameLength;
            var methodCount = (int) Header.CompressionMethodNameCount;
            var bufferSize = checked(nameLength * methodCount);

            var buffer = archive.ReadSpan(bufferSize);

            CompressionMethods = new CompressionMethod[methodCount + 1];
            CompressionMethods[0] = CompressionMethod.None;
            for (var i = 0; i < methodCount; i++)
            {
                var name = Encoding.ASCII.GetString(buffer.Slice(i * nameLength, nameLength)).TrimEnd('\0');
                if (string.IsNullOrEmpty(name))
                    continue;

                if (!Enum.TryParse(name, true, out CompressionMethod method))
                {
                    Log.Warning("Unknown compression method '{CompressionMethod}' in {ArchiveName}", name, Ar.Name);
                    method = CompressionMethod.Unknown;
                }

                CompressionMethods[i + 1] = method;
            }

            // Chunk block signatures
            if (Header.ContainerFlags.HasFlag(EIoContainerFlags.Signed))
            {
                var hashSize = archive.Read<int>();
                // tocSignature and blockSignature both byte[hashSize]
                // and ChunkBlockSignature of FSHAHash[Header.TocCompressedBlockEntryCount]
                archive.Position += hashSize + hashSize;
                if (Header.HasEncryptedTocSections()) archive.Position += hashSize; // IV signature
                archive.Position += FSHAHash.SIZE * Header.TocCompressedBlockEntryCount;

                // You could verify hashes here but nah
            }

            // Patch containers have patch flags for each TOC entry
            if (Header.Version >= EIoStoreTocVersion.TocPatchFlags && Header.ContainerFlags.HasFlag(EIoContainerFlags.Patch))
            {
                PatchFlags = archive.ReadArray<EIoStoreTocPatchFlags>((int) Header.TocEntryCount);
            }

            // Directory index
            if (Header.Version >= EIoStoreTocVersion.DirectoryIndex &&
                Header.ContainerFlags.HasFlag(EIoContainerFlags.Indexed) &&
                Header.DirectoryIndexSize > 0)
            {
                if (readOptions.HasFlag(EIoStoreTocReadOptions.ReadDirectoryIndex))
                {
                    DirectoryIndexBufferOffset = archive.Position;
                }
                else
                {
                    archive.Position += Header.DirectoryIndexSize;
                }

            }

            // Meta
            if (readOptions.HasFlag(EIoStoreTocReadOptions.ReadTocMeta) && Header.HasEncryptedTocSections())
            {
                // Chunk metas then source hashes, decrypted with the chunk ids
                _encryptedToolingSections = archive.ReadBytes((int) (Header.ChunkMetaDataSize + Header.SourceHashesSize));
            }
            else if (readOptions.HasFlag(EIoStoreTocReadOptions.ReadTocMeta))
            {
                var replacedIoChunkHashWithIoHash = Header.Version >= EIoStoreTocVersion.ReplaceIoChunkHashWithIoHash;
                ChunkMetas = new FIoStoreTocEntryMeta[Header.TocEntryCount];
                for (int i = 0; i < Header.TocEntryCount; i++)
                {
                    ChunkMetas[i] = new FIoStoreTocEntryMeta(archive, replacedIoChunkHashWithIoHash);
                }

                // Source hashes (FIoChunkId + FIoHash) follow the metas
                if (Header.Version >= EIoStoreTocVersion.AddedSourceHashes && Header.TocSourceHashCount > 0)
                    archive.Position += Header.TocSourceHashCount * (12 + 20);

                // OnDemand
                if (Header.Version == EIoStoreTocVersion.OnDemandMetaData && Header.ContainerFlags.HasFlag(EIoContainerFlags.OnDemand))
                {
                    // FIoStoreTocOnDemandChunkMeta (FIoHash) OnDemandChunkMeta;
                    archive.Position += Header.TocEntryCount * FSHAHash.SIZE;
                    // FIoStoreTocOnDemandCompressedBlockMeta (FIoHash) OnDemandCompressedBlockMeta;
                    archive.Position += Header.TocCompressedBlockEntryCount * FSHAHash.SIZE;
                }
            }
        }
    }

    public enum EIoStoreTocPatchFlags : byte
    {
        None = 0,
        Deleted = (1 << 0)
    }
}
