"""
Propiedades y constantes forenses de IPEDPY.
Fidelidad 100% con BasicProps y ExtraProperties de IPED (Java).
"""

from typing import Final


class BasicProps:
    """Propiedades nucleares que componen un IItem."""

    ID: Final[str] = "id"
    PARENT_ID: Final[str] = "parentId"
    PARENT_IDS: Final[str] = "parentIds"
    EVIDENCE_UUID: Final[str] = "evidenceUUID"
    NAME: Final[str] = "name"
    EXT: Final[str] = "ext"
    TYPE: Final[str] = "type"
    LENGTH: Final[str] = "size"
    CREATED: Final[str] = "created"
    ACCESSED: Final[str] = "accessed"
    MODIFIED: Final[str] = "modified"
    CHANGED: Final[str] = "changed"
    PATH: Final[str] = "path"
    CATEGORY: Final[str] = "category"
    DELETED: Final[str] = "deleted"
    CONTENT: Final[str] = "content"
    HASH: Final[str] = "hash"
    IS_DIR: Final[str] = "isDir"
    IS_ROOT: Final[str] = "isRoot"
    HAS_CHILDREN: Final[str] = "hasChildren"
    CARVED: Final[str] = "carved"
    SUBITEM: Final[str] = "subitem"
    SUBITEM_ID: Final[str] = "subitemId"
    OFFSET: Final[str] = "offset"
    TIMEOUT: Final[str] = "timeout"
    CONTENT_TYPE: Final[str] = "contentType"
    TREE_NODE: Final[str] = "treeNode"
    THUMB: Final[str] = "thumbnail"
    META_ADDRESS: Final[str] = "metaAddress"
    MFT_SEQUENCE: Final[str] = "MFTSequence"
    FILESYSTEM_ID: Final[str] = "fileSystemId"
    TIMESTAMP: Final[str] = "timeStamp"
    TIME_EVENT: Final[str] = "timeEvent"

    TRACK_ID: Final[str] = "trackId"
    PARENT_TRACK_ID: Final[str] = "parentTrackId"
    CONTAINER_TRACK_ID: Final[str] = "containerTrackId"

    ALL_PROPS: frozenset[str] = frozenset(
        {
            ID,
            PARENT_ID,
            PARENT_IDS,
            EVIDENCE_UUID,
            NAME,
            EXT,
            TYPE,
            LENGTH,
            CREATED,
            ACCESSED,
            MODIFIED,
            CHANGED,
            PATH,
            CATEGORY,
            DELETED,
            CONTENT,
            HASH,
            IS_DIR,
            IS_ROOT,
            HAS_CHILDREN,
            CARVED,
            SUBITEM,
            SUBITEM_ID,
            OFFSET,
            TIMEOUT,
            CONTENT_TYPE,
            TREE_NODE,
            THUMB,
            TIMESTAMP,
            TIME_EVENT,
        }
    )


class ExtraProperties:
    """Metadados extendidos generados por parsers especializados."""

    GLOBAL_ID: Final[str] = "globalId"
    DATASOURCE_READER: Final[str] = "X-Reader"
    EMBEDDED_FOLDER: Final[str] = "IpedEmbeddeFolder"
    DELETED_EMBEDDED: Final[str] = "IpedDeletedEmbeddedItem"

    # Mensajería y Chats
    MESSAGE_PREFIX: Final[str] = "Message-"
    MESSAGE_SUBJECT: Final[str] = "Message-Subject"
    MESSAGE_BODY: Final[str] = "Message-Body"

    CONVERSATION_PREFIX: Final[str] = "Conversation:"
    CONVERSATION_ID: Final[str] = "Conversation:id"
    CONVERSATION_ACCOUNT: Final[str] = "Conversation:Account"
    CONVERSATION_NAME: Final[str] = "Conversation:Name"
    CONVERSATION_TYPE: Final[str] = "Conversation:Type"
    CONVERSATION_IS_OWNER_ADMIN: Final[str] = "Conversation:isOwnerAdmin"
    CONVERSATION_ADMINS: Final[str] = "Conversation:Admins"
    CONVERSATION_PARTICIPANTS: Final[str] = "Conversation:Participants"
    CONVERSATION_MESSAGES_COUNT: Final[str] = "Conversation:messagesCount"

    COMMUNICATION_PREFIX: Final[str] = "Communication:"
    COMMUNICATION_DIRECTION: Final[str] = "Communication:Direction"
    COMMUNICATION_FROM: Final[str] = "Communication:From"
    COMMUNICATION_TO: Final[str] = "Communication:To"
    COMMUNICATION_DATE: Final[str] = "Communication:Date"
    COMMUNICATION_PARTICIPANTS: Final[str] = "Communication:Participants"

    GROUP_ID: Final[str] = "GroupID"
    IS_GROUP_MESSAGE: Final[str] = "isGroupMessage"

    # Geolocalización
    GEO_LATITUDE: Final[str] = "geo:latitude"
    GEO_LONGITUDE: Final[str] = "geo:longitude"
    GEO_ALTITUDE: Final[str] = "geo:altitude"
    GEO_TIMESTAMP: Final[str] = "geo:timestamp"
    GEO_ADDRESS: Final[str] = "geo:address"
