// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice Native-coin purchases of access to an immutable Xite subject.
/// @dev Subject commitments and recipient key derivation are off-chain.
/// A purchase records an entitlement. Delivery happens on the seller's peer.
contract XiteSales {
    error InvalidTerms();
    error OfferExists();
    error UnknownOffer();
    error NotSeller();
    error SaleClosed();
    error WrongPrice();
    error InvalidRecipient();
    error AlreadyPurchased();
    error UnknownOrder();
    error PaymentFailed();
    error ReentrantCall();

    event Created(
        bytes32 indexed id,
        address indexed seller,
        bytes32 indexed subject,
        address payout,
        uint256 price,
        bool single
    );
    event Purchased(bytes32 indexed id, uint256 indexed index, bytes32 indexed recipientHash);
    event Closed(bytes32 indexed id);

    struct Sale {
        address seller;
        bytes32 subject;
        address payable payout;
        uint256 price;
        bool single;
        bool closed;
        bytes[] recipients;
        mapping(bytes32 => bool) purchased;
    }

    mapping(bytes32 => Sale) private sales;
    bool private paying;

    modifier outsidePayment() {
        if (paying) revert ReentrantCall();
        _;
    }

    /// @notice The seller commits to an application-defined resource and its terms.
    /// Terms cannot be edited or reopened. A new offer needs a new subject.
    function create(bytes32 subject, address payable payout, uint256 price, bool single)
        external outsidePayment returns (bytes32 id)
    {
        if (subject == bytes32(0) || payout == address(0) || payout == address(this) || price == 0) {
            revert InvalidTerms();
        }
        id = keccak256(abi.encode(msg.sender, subject));
        Sale storage sale = sales[id];
        if (sale.seller != address(0)) revert OfferExists();

        sale.seller = msg.sender;
        sale.subject = subject;
        sale.payout = payout;
        sale.price = price;
        sale.single = single;
        emit Created(id, msg.sender, subject, payout, price, single);
    }

    /// @notice Pay once for an X-Wing recipient public key. The key is public.
    /// Clients must supply an authenticated, usable key before paying.
    function buy(bytes32 id, bytes calldata recipient) external payable outsidePayment {
        Sale storage sale = lookup(id);
        if (sale.closed) revert SaleClosed();
        if (msg.value != sale.price) revert WrongPrice();
        if (recipient.length != 1216 || bytes32(recipient[1184:]) == bytes32(0)) revert InvalidRecipient();

        bytes32 digest = keccak256(recipient);
        if (sale.purchased[digest]) revert AlreadyPurchased();

        uint256 index = sale.recipients.length;
        sale.purchased[digest] = true;
        sale.recipients.push(recipient);
        emit Purchased(id, index, digest);
        if (sale.single) stop(id, sale);

        // A rejected transfer reverts the order, events and single-sale closure.
        paying = true;
        (bool paid,) = sale.payout.call{value: msg.value}("");
        if (!paid) revert PaymentFailed();
        paying = false;
    }

    function close(bytes32 id) external outsidePayment {
        Sale storage sale = lookup(id);
        if (sale.seller != msg.sender) revert NotSeller();
        if (sale.closed) revert SaleClosed();
        stop(id, sale);
    }

    function offer(bytes32 id) external view returns (
        address seller, bytes32 subject, address payout, uint256 price, bool single, bool closed, uint256 count
    ) {
        Sale storage sale = lookup(id);
        return (
            sale.seller, sale.subject, sale.payout, sale.price,
            sale.single, sale.closed, sale.recipients.length
        );
    }

    function purchased(bytes32 id, bytes32 recipientHash) external view returns (bool) {
        return lookup(id).purchased[recipientHash];
    }

    /// @notice Sequential, zero-based access to paid recipients, even after close.
    function order(bytes32 id, uint256 index) external view returns (bytes memory recipient) {
        Sale storage sale = lookup(id);
        if (index >= sale.recipients.length) revert UnknownOrder();
        return sale.recipients[index];
    }

    function lookup(bytes32 id) private view returns (Sale storage sale) {
        sale = sales[id];
        if (sale.seller == address(0)) revert UnknownOffer();
    }

    function stop(bytes32 id, Sale storage sale) private {
        sale.closed = true;
        emit Closed(id);
    }
}
