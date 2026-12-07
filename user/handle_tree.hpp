/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

//
// handle_tree.hpp - Shared O(1)-space intrusive parent-child handle tree
//
// Node must expose pointers `Node* parent`, `Node* first_child`, and
// `Node* next_sibling` (initialized to nullptr). `revoke_postorder(root, fn)`
// detaches `root` from its parent (if any) and visits every node in `root`'s
// subtree bottom-up (children before parent) without recursion or fixed-size
// stacks, so arbitrary derivation depths are revoked completely.
//

namespace signetos::user::htree {

template <class Node>
inline void attach(Node* child, Node* parent) {
  child->parent = parent;
  child->first_child = nullptr;
  if (parent != nullptr) {
    child->next_sibling = parent->first_child;
    parent->first_child = child;
  } else {
    child->next_sibling = nullptr;
  }
}

template <class Node>
inline void detach(Node* node) {
  Node* p = node->parent;
  if (p == nullptr) {
    return;
  }
  Node** link = &p->first_child;
  while (*link != nullptr) {
    if (*link == node) {
      *link = node->next_sibling;
      break;
    }
    link = &(*link)->next_sibling;
  }
  node->parent = nullptr;
  node->next_sibling = nullptr;
}

// Detaches `root` from its parent and invokes `fn(Node*)` on every node in its
// subtree in post-order. Each node's tree links are cleared before `fn(cur)` is
// called, so `fn` may safely zero or free `cur`.
template <class Node, class Fn>
inline void revoke_postorder(Node* root, Fn&& fn) {
  if (root == nullptr) {
    return;
  }
  detach(root);
  Node* cur = root;
  while (cur != nullptr) {
    if (cur->first_child != nullptr) {
      cur = cur->first_child;
      continue;
    }
    Node* parent = cur->parent;
    Node* sib = cur->next_sibling;
    if (parent != nullptr) {
      parent->first_child = sib;
    }
    cur->parent = nullptr;
    cur->next_sibling = nullptr;
    fn(cur);
    cur = (sib != nullptr) ? sib : parent;
  }
}

}  // namespace signetos::user::htree
